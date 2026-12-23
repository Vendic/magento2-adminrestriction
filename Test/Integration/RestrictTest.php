<?php

/**
 * @copyright   Copyright (c) Vendic B.V https://vendic.nl/
 */
declare(strict_types=1);

namespace MSP\AdminRestriction\Test\Integration;

use Laminas\Stdlib\Parameters;
use Magento\Framework\App\ActionFlag;
use Magento\Framework\App\ActionInterface;
use Magento\Framework\App\Config\MutableScopeConfigInterface;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\App\Response\Http as HttpResponse;
use Magento\Framework\App\State;
use Magento\Framework\Event\ConfigInterface as EventConfigInterface;
use Magento\Framework\Event\Observer;
use Magento\Framework\HTTP\PhpEnvironment\RemoteAddress;
use Magento\Framework\Interception\PluginList\PluginList;
use Magento\Framework\Module\Manager as ModuleManager;
use Magento\TestFramework\Helper\Bootstrap;
use Magento\TestFramework\ObjectManager;
use Magento\TwoFactorAuth\Model\TfaSession;
use MSP\AdminRestriction\Api\RestrictInterface;
use MSP\AdminRestriction\Model\Restrict;
use MSP\AdminRestriction\Observer\CheckAdminRestriction;
use MSP\AdminRestriction\Plugin\BypassTwoFactorAuth;
use MSP\SecuritySuiteCommon\Api\LockDownInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Verifies IP restriction, 2FA bypass interception, and adminhtml observer behavior against Magento DI.
 *
 * @magentoAppIsolation enabled
 */
class RestrictTest extends TestCase
{
    private const ALLOWED_IP = '203.0.113.10';
    private const OTHER_IP = '198.51.100.20';

    private ObjectManager $objectManager;

    protected function setUp(): void
    {
        $this->objectManager = Bootstrap::getObjectManager();

        // Configure RemoteAddress the way Magento 2.4.9's app/etc/di.xml does, plus headers
        // third-party extensions may add. Restrict must still read REMOTE_ADDR only.
        $this->objectManager->configure([
            RemoteAddress::class => [
                'arguments' => [
                    'alternativeHeaders' => [
                        'x-forwarded-for' => 'HTTP_X_FORWARDED_FOR',
                        'x-cf-connecting-ip' => 'HTTP_CF_CONNECTING_IP',
                        'x-client-ip' => 'HTTP_X_REAL_IP',
                    ],
                ],
            ],
        ]);

        $config = $this->objectManager->get(MutableScopeConfigInterface::class);
        $config->setValue(RestrictInterface::XML_PATH_ENABLED, '1', 'default');
        $config->setValue(RestrictInterface::XML_PATH_AUTHORIZED_RANGES, self::ALLOWED_IP, 'default');
    }

    /**
     * @return array<string, array{string, array<string, string>, bool}>
     */
    public static function requestProvider(): array
    {
        $allowed = self::ALLOWED_IP;
        $other = self::OTHER_IP;

        return [
            'allowed address' => [$allowed, [], true],
            'allowed address with another forwarded address' => [$allowed, ['HTTP_X_FORWARDED_FOR' => $other], true],
            'allowed address with another CF-Connecting-IP' => [$allowed, ['HTTP_CF_CONNECTING_IP' => $other], true],
            'other address' => [$other, [], false],
            'other address with a spoofed X-Forwarded-For' => [$other, ['HTTP_X_FORWARDED_FOR' => $allowed], false],
            'other address with a spoofed X-Forwarded-For list' => [
                $other,
                ['HTTP_X_FORWARDED_FOR' => $allowed . ', ' . $other],
                false,
            ],
            'other address with a spoofed CF-Connecting-IP' => [$other, ['HTTP_CF_CONNECTING_IP' => $allowed], false],
            'other address with a spoofed X-Real-IP' => [$other, ['HTTP_X_REAL_IP' => $allowed], false],
        ];
    }

    /**
     * @dataProvider requestProvider
     * @param array<string, string> $headers
     */
    #[DataProvider('requestProvider')]
    public function testIsAllowedUsesTheServerAddress(string $remoteAddr, array $headers, bool $allowed): void
    {
        $this->prepareRequest($remoteAddr, $headers);

        self::assertSame($allowed, $this->createRestrict(State::MODE_PRODUCTION)->isAllowed());
        self::assertSame($allowed, $this->createRestrict(State::MODE_DEFAULT)->isAllowed());
    }

    /**
     * @dataProvider requestProvider
     * @param array<string, string> $headers
     */
    #[DataProvider('requestProvider')]
    public function testTwoFactorAuthIsOnlyBypassedForTheServerAddress(
        string $remoteAddr,
        array $headers,
        bool $allowed
    ): void {
        $this->prepareRequest($remoteAddr, $headers);
        $plugin = $this->objectManager->create(BypassTwoFactorAuth::class, [
            'restrict' => $this->createRestrict(State::MODE_PRODUCTION),
        ]);

        self::assertSame($allowed, $plugin->afterIsGranted($this->objectManager->create(TfaSession::class), false));
    }

    /**
     * Verifies Magento's real interception stack registers BypassTwoFactorAuth on TfaSession
     * and grants 2FA bypass when the module is enabled and REMOTE_ADDR is allowed.
     */
    public function testTfaSessionInterceptorGrantsBypassWhenEnabledAndAllowed(): void
    {
        $config = $this->objectManager->get(MutableScopeConfigInterface::class);
        $config->setValue('twofactorauth/general/enable', '1', 'default');
        $config->setValue('twofactorauth/general/disable_in_developer_mode', '0', 'default');
        $config->setValue(RestrictInterface::XML_PATH_ENABLED, '1', 'default');

        $this->prepareRequest(self::ALLOWED_IP, []);

        $restrictFixture = $this->createRestrict(State::MODE_PRODUCTION);
        $this->objectManager->removeSharedInstance(RestrictInterface::class, true);
        $this->objectManager->addSharedInstance($restrictFixture, RestrictInterface::class, true);
        self::assertSame($restrictFixture, $this->objectManager->get(RestrictInterface::class));

        $pluginList = $this->objectManager->get(PluginList::class);
        $plugins = $pluginList->getNext(TfaSession::class, 'isGranted');
        self::assertIsArray($plugins);

        $tfaSession = $this->objectManager->create(TfaSession::class);
        self::assertInstanceOf(TfaSession::class, $tfaSession);
        self::assertTrue($tfaSession->isGranted());
    }

    /**
     * Isolated test method verifying the intercepted TfaSession does not grant bypass
     * when MSP_AdminRestriction is disabled (avoids PluginList::getPlugin() instance caching across cases).
     */
    public function testTfaSessionInterceptorDeniesBypassWhenModuleDisabled(): void
    {
        $config = $this->objectManager->get(MutableScopeConfigInterface::class);
        $config->setValue('twofactorauth/general/enable', '1', 'default');
        $config->setValue('twofactorauth/general/disable_in_developer_mode', '0', 'default');
        $config->setValue(RestrictInterface::XML_PATH_ENABLED, '0', 'default');

        $this->prepareRequest(self::ALLOWED_IP, []);

        $restrictFixture = $this->createRestrict(State::MODE_PRODUCTION);
        $this->objectManager->removeSharedInstance(RestrictInterface::class, true);
        $this->objectManager->addSharedInstance($restrictFixture, RestrictInterface::class, true);
        self::assertSame($restrictFixture, $this->objectManager->get(RestrictInterface::class));

        $tfaSession = $this->objectManager->create(TfaSession::class);
        self::assertInstanceOf(TfaSession::class, $tfaSession);
        self::assertFalse($tfaSession->isGranted());
    }

    public function testTwoFactorAuthIsNotBypassedWhenModuleIsDisabled(): void
    {
        $this->objectManager->get(MutableScopeConfigInterface::class)->setValue(
            RestrictInterface::XML_PATH_ENABLED,
            '0',
            'default'
        );
        $this->prepareRequest(self::ALLOWED_IP, []);

        $plugin = $this->objectManager->create(BypassTwoFactorAuth::class, [
            'restrict' => $this->createRestrict(State::MODE_PRODUCTION),
        ]);

        self::assertFalse($plugin->afterIsGranted($this->objectManager->create(TfaSession::class), false));
    }

    public function testEmptyAuthorizedRangesFailClosedForIpv4AndIpv6(): void
    {
        $this->objectManager->get(MutableScopeConfigInterface::class)->setValue(
            RestrictInterface::XML_PATH_AUTHORIZED_RANGES,
            '',
            'default'
        );

        foreach ([self::ALLOWED_IP, '0.0.0.0', '::1', '2001:db8::1'] as $ip) {
            $this->prepareRequest($ip, []);
            $restrict = $this->createRestrict(State::MODE_PRODUCTION);
            self::assertFalse($restrict->isAllowed(), sprintf('Expected empty ranges to deny %s', $ip));

            $plugin = $this->objectManager->create(BypassTwoFactorAuth::class, [
                'restrict' => $restrict,
            ]);
            self::assertFalse(
                $plugin->afterIsGranted($this->objectManager->create(TfaSession::class), false),
                sprintf('Expected empty ranges to keep 2FA enabled for %s', $ip)
            );
        }
    }

    public function testIpv6CidrRangesAreMatchedStrictly(): void
    {
        $this->objectManager->get(MutableScopeConfigInterface::class)->setValue(
            RestrictInterface::XML_PATH_AUTHORIZED_RANGES,
            '2001:db8::/32, ' . self::ALLOWED_IP . ',',
            'default'
        );

        $this->prepareRequest('2001:db8::42', []);
        self::assertTrue($this->createRestrict(State::MODE_PRODUCTION)->isAllowed());

        $this->prepareRequest('::1', []);
        self::assertFalse($this->createRestrict(State::MODE_PRODUCTION)->isAllowed());

        $this->prepareRequest('2001:db9::1', []);
        self::assertFalse($this->createRestrict(State::MODE_PRODUCTION)->isAllowed());

        $this->prepareRequest('0.0.0.0', []);
        self::assertFalse($this->createRestrict(State::MODE_PRODUCTION)->isAllowed());
    }

    /**
     * @magentoAppArea adminhtml
     */
    public function testAdminhtmlObserverRegistrationAndActionInterfaceCompatibility(): void
    {
        $eventConfig = $this->objectManager->get(EventConfigInterface::class);
        $observers = $eventConfig->getObservers('controller_action_predispatch');
        self::assertArrayHasKey('admin_restriction_check', $observers);
        self::assertSame(CheckAdminRestriction::class, $observers['admin_restriction_check']['instance']);

        $this->prepareRequest(self::OTHER_IP, []);
        $this->objectManager->get(MutableScopeConfigInterface::class)->setValue(
            CheckAdminRestriction::XML_PATH_CONFIG_ENABLE,
            '0',
            'default'
        );

        $actionFlag = $this->objectManager->get(ActionFlag::class);
        $actionFlag->set('', ActionInterface::FLAG_NO_DISPATCH, false);

        $moduleManager = $this->createStub(ModuleManager::class);
        $moduleManager->method('isEnabled')->willReturnCallback(
            static fn (string $module): bool => match ($module) {
                'Magento_TwoFactorAuth' => true,
                'MarkShust_DisableTwoFactorAuth' => true,
                default => false,
            }
        );

        $observer = $this->objectManager->create(CheckAdminRestriction::class, [
            'restrict' => $this->createRestrict(State::MODE_PRODUCTION),
            'moduleManager' => $moduleManager,
            'appState' => $this->objectManager->create(State::class, ['mode' => State::MODE_PRODUCTION]),
        ]);

        // Exercise modern ActionInterface controller (not extending deprecated Action).
        $modernAction = new class implements ActionInterface {
            public function execute()
            {
                return null;
            }
        };
        $eventObserver = new Observer(['controller_action' => $modernAction]);
        $observer->execute($eventObserver);

        self::assertTrue((bool) $actionFlag->get('', ActionInterface::FLAG_NO_DISPATCH));
        $response = $this->objectManager->get(HttpResponse::class);
        self::assertSame(LockDownInterface::HTTP_LOCKDOWN_CODE, $response->getStatusCode());
    }

    /**
     * @param array<string, string> $headers
     */
    private function prepareRequest(string $remoteAddr, array $headers): void
    {
        /** @var \Magento\Framework\App\Request\Http $request */
        $request = $this->objectManager->get(RequestInterface::class);
        $request->setServer(new Parameters(['REMOTE_ADDR' => $remoteAddr] + $headers));

        $this->objectManager->removeSharedInstance(RemoteAddress::class);
    }

    private function createRestrict(string $mode): Restrict
    {
        return $this->objectManager->create(Restrict::class, [
            'appState' => $this->objectManager->create(State::class, ['mode' => $mode]),
        ]);
    }
}
