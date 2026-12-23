<?php

/**
 * @copyright   Copyright (c) Vendic B.V https://vendic.nl/
 */
declare(strict_types=1);

namespace MSP\AdminRestriction\Test\Unit\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\App\State;
use MSP\AdminRestriction\Api\RestrictInterface;
use MSP\AdminRestriction\Model\IpRangeParser;
use MSP\AdminRestriction\Model\Restrict;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class RestrictTest extends TestCase
{
    /**
     * @return array<string, array{mixed, mixed, bool}>
     */
    public static function ipRangeProvider(): array
    {
        return [
            'exact ipv4 match' => ['203.0.113.10', '203.0.113.10', true],
            'exact ipv4 mismatch' => ['203.0.113.11', '203.0.113.10', false],
            'ipv4 /32 match' => ['203.0.113.10', '203.0.113.10/32', true],
            'ipv4 /24 match' => ['192.168.1.42', '192.168.1.0/24', true],
            'ipv4 /24 mismatch' => ['192.168.2.1', '192.168.1.0/24', false],
            'ipv4 non-byte-boundary /28 match' => ['10.0.0.15', '10.0.0.0/28', true],
            'ipv4 non-byte-boundary /28 mismatch' => ['10.0.0.16', '10.0.0.0/28', false],
            'ipv4 /0 explicit wildcard' => ['203.0.113.10', '0.0.0.0/0', true],
            'ipv6 exact match' => ['2001:db8::1', '2001:db8::1', true],
            'ipv6 expanded vs compressed match' => ['2001:0db8:0000:0000:0000:0000:0000:0001', '2001:db8::1', true],
            'ipv6 exact mismatch' => ['::1', '2001:db8::1', false],
            'ipv6 /32 match' => ['2001:db8:abcd::1', '2001:db8::/32', true],
            'ipv6 /32 mismatch' => ['2001:db9::1', '2001:db8::/32', false],
            'ipv6 non-byte-boundary /35 match' => ['2001:db8:1fff::1', '2001:db8::/35', true],
            'ipv6 non-byte-boundary /35 mismatch' => ['2001:db8:2000::1', '2001:db8::/35', false],
            'ipv4-mapped ipv6 does not match ipv4 entry' => ['::ffff:203.0.113.10', '203.0.113.10', false],
            'ipv4-mapped ipv6 matches ipv6 cidr entry' => ['::ffff:203.0.113.10', '::ffff:203.0.113.0/120', true],
            'ipv6 loopback against empty range' => ['::1', '', false],
            'ipv4 zero address against empty range' => ['0.0.0.0', '', false],
            'ipv4 against empty range' => ['203.0.113.10', '', false],
            'empty ip against valid range' => ['', '203.0.113.10', false],
            'empty ip against empty range' => ['', '', false],
            'ipv6 against ipv4 range' => ['::1', '203.0.113.10/32', false],
            'ipv4 against ipv6 range' => ['203.0.113.10', '2001:db8::/32', false],
            'ipv4 zero against ipv6 range' => ['0.0.0.0', '2001:db8::1', false],
            'invalid ipv4 prefix > 32' => ['203.0.113.10', '203.0.113.10/33', false],
            'invalid ipv6 prefix > 128' => ['2001:db8::1', '2001:db8::1/129', false],
            'negative prefix' => ['203.0.113.10', '203.0.113.10/-1', false],
            'non-numeric prefix' => ['203.0.113.10', '203.0.113.10/abc', false],
            'empty prefix after slash' => ['203.0.113.10', '203.0.113.10/', false],
            'multiple slashes' => ['203.0.113.10', '203.0.113.10/24/16', false],
            'malformed ip' => ['not-an-ip', '203.0.113.10', false],
            'malformed range' => ['203.0.113.10', 'not-a-range', false],
            'whitespace around values' => [' 203.0.113.10 ', ' 203.0.113.0/24 ', true],
            'null ip' => [null, '203.0.113.10', false],
            'null range' => ['203.0.113.10', null, false],
        ];
    }

    /**
     * @dataProvider ipRangeProvider
     */
    #[DataProvider('ipRangeProvider')]
    public function testIsIpInRange(mixed $ipAddress, mixed $range, bool $expected): void
    {
        $restrict = $this->createRestrict('203.0.113.10', null, State::MODE_PRODUCTION);

        self::assertSame($expected, $restrict->isIpInRange($ipAddress, $range));
    }

    /**
     * @return array<string, array{?string, array<int, string>}>
     */
    public static function allowedRangesProvider(): array
    {
        return [
            'null config' => [null, []],
            'empty string' => ['', []],
            'whitespace only' => ["  \t\n ", []],
            'delimiters only' => [', ; ,', []],
            'trailing comma' => ['203.0.113.10,', ['203.0.113.10']],
            'leading and trailing delimiters' => [', 203.0.113.10 ; 198.51.100.0/24, 2001:db8::/32 ; ', [
                '203.0.113.10',
                '198.51.100.0/24',
                '2001:db8::/32',
            ]],
        ];
    }

    /**
     * @dataProvider allowedRangesProvider
     * @param array<int, string> $expected
     */
    #[DataProvider('allowedRangesProvider')]
    public function testGetAllowedRanges(?string $configValue, array $expected): void
    {
        $restrict = $this->createRestrict('203.0.113.10', $configValue, State::MODE_PRODUCTION);

        self::assertSame($expected, $restrict->getAllowedRanges());
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function applicationModeProvider(): array
    {
        return [
            'developer mode always denies' => [State::MODE_DEVELOPER, false],
            'default mode enforces allowlist' => [State::MODE_DEFAULT, true],
            'production mode enforces allowlist' => [State::MODE_PRODUCTION, true],
        ];
    }

    /**
     * @dataProvider applicationModeProvider
     */
    #[DataProvider('applicationModeProvider')]
    public function testIsAllowedRespectsApplicationMode(string $mode, bool $expected): void
    {
        $restrict = $this->createRestrict('203.0.113.10', '203.0.113.10', $mode);

        self::assertSame($expected, $restrict->isAllowed());
    }

    public function testIsAllowedFailsClosedWhenAuthorizedRangesEmpty(): void
    {
        foreach ([State::MODE_DEFAULT, State::MODE_PRODUCTION] as $mode) {
            foreach (['203.0.113.10', '0.0.0.0', '::1', '2001:db8::1'] as $ip) {
                $restrict = $this->createRestrict($ip, '', $mode);
                self::assertFalse($restrict->isAllowed(), sprintf('Expected empty ranges to deny %s in %s mode', $ip, $mode));
            }
        }
    }

    public function testIsAllowedFailsClosedWhenRemoteAddrEmptyOrAbsent(): void
    {
        self::assertFalse($this->createRestrict('', '203.0.113.10', State::MODE_PRODUCTION)->isAllowed());
        self::assertFalse($this->createRestrict(null, '203.0.113.10', State::MODE_PRODUCTION)->isAllowed());
    }

    public function testIsAllowedFailsClosedWhenRequestIsNotPhpEnvironmentRequest(): void
    {
        $request = $this->createStub(RequestInterface::class);
        $scopeConfig = $this->createStub(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')->willReturn('203.0.113.10');
        $appState = $this->createStub(State::class);
        $appState->method('getMode')->willReturn(State::MODE_PRODUCTION);

        $restrict = new Restrict($request, $scopeConfig, $appState, new IpRangeParser());

        self::assertFalse($restrict->isAllowed());
    }

    public function testIsAllowedIgnoresTrailingCommaForIpv6AndZeroAddress(): void
    {
        self::assertFalse($this->createRestrict('::1', '203.0.113.10,', State::MODE_PRODUCTION)->isAllowed());
        self::assertFalse($this->createRestrict('0.0.0.0', '203.0.113.10,', State::MODE_PRODUCTION)->isAllowed());
        self::assertTrue($this->createRestrict('203.0.113.10', '203.0.113.10,', State::MODE_PRODUCTION)->isAllowed());
    }

    public function testIsAllowedMatchesIpv4AndIpv6FromRemoteAddrOnly(): void
    {
        self::assertTrue(
            $this->createRestrict('2001:db8::42', '203.0.113.10, 2001:db8::/32', State::MODE_PRODUCTION)->isAllowed()
        );
        self::assertFalse(
            $this->createRestrict('198.51.100.20', '203.0.113.10, 2001:db8::/32', State::MODE_PRODUCTION)->isAllowed()
        );
    }

    private function createRestrict(?string $remoteAddr, ?string $ranges, string $mode): Restrict
    {
        $request = $this->createStub(HttpRequest::class);
        $request->method('getServer')->willReturnCallback(
            static fn (?string $name = null, mixed $default = null): mixed => $name === 'REMOTE_ADDR' && $remoteAddr !== null
                ? $remoteAddr
                : $default
        );

        $scopeConfig = $this->createStub(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')->willReturnCallback(
            static fn (string $path): mixed => $path === RestrictInterface::XML_PATH_AUTHORIZED_RANGES
                ? $ranges
                : null
        );

        $appState = $this->createStub(State::class);
        $appState->method('getMode')->willReturn($mode);

        return new Restrict($request, $scopeConfig, $appState, new IpRangeParser());
    }
}
