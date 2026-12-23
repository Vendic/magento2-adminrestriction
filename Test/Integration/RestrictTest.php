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
 * Magento 2.4.9 configures RemoteAddress to return the first X-Forwarded-For IP, and modules can add
 * other headers to it. The client controls all of them. The IP restriction must only use the address
 * the web server sees (REMOTE_ADDR).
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

        // Configure RemoteAddress the way Magento 2.4.9's app/etc/di.xml does, plus the headers a module such
        // as a GeoIP extension adds. The test then also covers 2.4.8, which reads REMOTE_ADDR by default.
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
        $config->setValue(
            RestrictInterface::XML_PATH_ENABLED,
            '1',
            'default'
        );
        $config->setValue(
            RestrictInterface::XML_PATH_AUTHORIZED_RANGES,
            self::ALLOWED_IP,
            'default'
        );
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
     * The annotation is for PHPUnit 9, the attribute for PHPUnit 10 and later.
     *
     * @dataProvider requestProvider
     */
    #[DataProvider('requestProvider')]
    public function testIsAllowedUsesTheServerAddress(string $remoteAddr, array $headers, bool $allowed): void
    {
        $this->prepareRequest($remoteAddr, $headers);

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
        array $headers,
        bool $allowed
    ): void {
        $this->prepareRequest($remoteAddr, $headers);
        // Call the plugin directly: Magento caches plugin instances, so a plugin running through
        // TfaSession would keep the Restrict instance, and the address, of the first data set.
        $plugin = $this->objectManager->create(BypassTwoFactorAuth::class, [
            'restrict' => $this->createRestrict(),
        ]);

        self::assertSame($allowed, $plugin->afterIsGranted($this->objectManager->create(TfaSession::class), false));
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
            'restrict' => $this->createRestrict(),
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
            $restrict = $this->createRestrict();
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
        self::assertTrue($this->createRestrict()->isAllowed());

        $this->prepareRequest('::1', []);
        self::assertFalse($this->createRestrict()->isAllowed());

        $this->prepareRequest('2001:db9::1', []);
        self::assertFalse($this->createRestrict()->isAllowed());

        $this->prepareRequest('0.0.0.0', []);
        self::assertFalse($this->createRestrict()->isAllowed());
    }

    /**
     * @param string $remoteAddr
     * @param array<string, string> $headers
     */
    private function prepareRequest(string $remoteAddr, array $headers): void
    {
        /** @var \Magento\Framework\App\Request\Http $request */
        $request = $this->objectManager->get(RequestInterface::class);
        $request->setServer(new Parameters(['REMOTE_ADDR' => $remoteAddr] + $headers));

        // RemoteAddress caches the address it read, so start from a new instance.
        $this->objectManager->removeSharedInstance(RemoteAddress::class);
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
