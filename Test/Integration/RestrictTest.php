<?php

/**
 * @copyright   Copyright (c) Vendic B.V https://vendic.nl/
 */
declare(strict_types=1);

namespace MSP\AdminRestriction\Test\Integration;

use Laminas\Stdlib\Parameters;
use Magento\Framework\App\Config\MutableScopeConfigInterface;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\App\State;
use Magento\Framework\HTTP\PhpEnvironment\RemoteAddress;
use Magento\TestFramework\Helper\Bootstrap;
use Magento\TestFramework\ObjectManager;
use Magento\TwoFactorAuth\Model\TfaSession;
use MSP\AdminRestriction\Api\RestrictInterface;
use MSP\AdminRestriction\Model\Restrict;
use MSP\AdminRestriction\Plugin\BypassTwoFactorAuth;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Magento 2.4.9 configures RemoteAddress to return the first X-Forwarded-For IP, which the client
 * controls. The IP restriction must keep using the address the web server sees (REMOTE_ADDR).
 *
 * @magentoAppIsolation enabled
 */
class RestrictTest extends TestCase
{
    private const ALLOWED_IP = '203.0.113.10';
    private const OTHER_IP = '198.51.100.20';

    /**
     * @var ObjectManager
     */
    private ObjectManager $objectManager;

    protected function setUp(): void
    {
        $this->objectManager = Bootstrap::getObjectManager();

        // Configure RemoteAddress the way Magento 2.4.9's app/etc/di.xml does, so the test also
        // proves the fix on 2.4.8, which reads REMOTE_ADDR by default.
        $this->objectManager->configure([
            RemoteAddress::class => [
                'arguments' => [
                    'alternativeHeaders' => ['x-forwarded-for' => 'HTTP_X_FORWARDED_FOR'],
                ],
            ],
        ]);

        $this->objectManager->get(MutableScopeConfigInterface::class)->setValue(
            RestrictInterface::XML_PATH_AUTHORIZED_RANGES,
            self::ALLOWED_IP,
            'default'
        );
    }

    /**
     * @return array<string, array{string, string|null, bool}>
     */
    public static function requestProvider(): array
    {
        return [
            'allowed address' => [self::ALLOWED_IP, null, true],
            'allowed address with another forwarded address' => [self::ALLOWED_IP, self::OTHER_IP, true],
            'other address' => [self::OTHER_IP, null, false],
            'other address with a spoofed allowed address' => [self::OTHER_IP, self::ALLOWED_IP, false],
            'other address with a spoofed allowed address first' => [
                self::OTHER_IP,
                self::ALLOWED_IP . ', ' . self::OTHER_IP,
                false,
            ],
        ];
    }

    /**
     * The annotation is for PHPUnit 9, the attribute for PHPUnit 10 and later.
     *
     * @dataProvider requestProvider
     */
    #[DataProvider('requestProvider')]
    public function testIsAllowedUsesTheServerAddress(string $remoteAddr, ?string $forwardedFor, bool $allowed): void
    {
        $this->prepareRequest($remoteAddr, $forwardedFor);

        self::assertSame($allowed, $this->createRestrict()->isAllowed());
    }

    /**
     * Two-factor authentication is only skipped when the server address is on the list.
     *
     * @dataProvider requestProvider
     */
    #[DataProvider('requestProvider')]
    public function testTwoFactorAuthIsOnlyBypassedForTheServerAddress(
        string $remoteAddr,
        ?string $forwardedFor,
        bool $allowed
    ): void {
        $this->prepareRequest($remoteAddr, $forwardedFor);
        // Call the plugin directly: Magento caches plugin instances, so a plugin running through
        // TfaSession would keep the Restrict instance, and the address, of the first data set.
        $plugin = $this->objectManager->create(BypassTwoFactorAuth::class, [
            'restrict' => $this->createRestrict(),
        ]);

        self::assertSame($allowed, $plugin->afterIsGranted($this->objectManager->create(TfaSession::class), false));
    }

    private function prepareRequest(string $remoteAddr, ?string $forwardedFor): void
    {
        $server = ['REMOTE_ADDR' => $remoteAddr];
        if ($forwardedFor !== null) {
            $server['HTTP_X_FORWARDED_FOR'] = $forwardedFor;
        }

        /** @var \Magento\Framework\App\Request\Http $request */
        $request = $this->objectManager->get(RequestInterface::class);
        $request->setServer(new Parameters($server));

        // RemoteAddress caches the address it read, so start from new instances.
        $this->objectManager->removeSharedInstance(RemoteAddress::class);
        $this->objectManager->removeSharedInstance('MSP\AdminRestriction\Model\ServerRemoteAddress');
    }

    /**
     * Integration tests run in developer mode, in which isAllowed() always denies. Use production
     * mode and let dependency injection supply everything else.
     */
    private function createRestrict(): Restrict
    {
        return $this->objectManager->create(Restrict::class, [
            'appState' => $this->objectManager->create(State::class, ['mode' => State::MODE_PRODUCTION]),
        ]);
    }
}
