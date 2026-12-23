<?php

/**
 * @copyright   Copyright (c) Vendic B.V https://vendic.nl/
 */
declare(strict_types=1);

namespace MSP\AdminRestriction\Test\Unit\Command;

use Magento\Framework\App\Cache\Manager;
use Magento\Framework\App\Config\ConfigResource\ConfigInterface;
use MSP\AdminRestriction\Api\RestrictInterface;
use MSP\AdminRestriction\Command\AddRestrictIp;
use MSP\AdminRestriction\Model\IpRangeParser;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

class AddRestrictIpTest extends TestCase
{
    public function testAppendsSingleAddressToEmptyListAndCleansConfigCache(): void
    {
        $scopeConfig = $this->createMock(ConfigInterface::class);
        $scopeConfig->expects($this->once())
            ->method('saveConfig')
            ->with(RestrictInterface::XML_PATH_AUTHORIZED_RANGES, '192.0.2.2', 'default', 0);

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->once())->method('clean')->with(['config']);

        $restrict = $this->createStub(RestrictInterface::class);
        $restrict->method('getAllowedRanges')->willReturn([]);

        $tester = new CommandTester(new AddRestrictIp($scopeConfig, $restrict, $cacheManager, new IpRangeParser()));
        $exitCode = $tester->execute(['ip' => '192.0.2.2']);

        self::assertSame(Command::SUCCESS, $exitCode);
        self::assertStringContainsString('192.0.2.2', $tester->getDisplay());
    }

    public function testAppendsMultipleNormalizedIpv4Ipv6AndCidrPreservingExisting(): void
    {
        $scopeConfig = $this->createMock(ConfigInterface::class);
        $scopeConfig->expects($this->once())
            ->method('saveConfig')
            ->with(
                RestrictInterface::XML_PATH_AUTHORIZED_RANGES,
                '203.0.113.10,192.0.2.0/24,2001:db8::/32,198.51.100.5',
                'default',
                0
            );

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->once())->method('clean')->with(['config']);

        $restrict = $this->createStub(RestrictInterface::class);
        $restrict->method('getAllowedRanges')->willReturn(['203.0.113.10']);

        $tester = new CommandTester(new AddRestrictIp($scopeConfig, $restrict, $cacheManager, new IpRangeParser()));
        $exitCode = $tester->execute(['ip' => ' 192.0.2.0/24 , 2001:db8::/32 ; 198.51.100.5 ']);

        self::assertSame(Command::SUCCESS, $exitCode);
    }

    public function testDeduplicatesWithinSingleInvocationAndAgainstExistingEntries(): void
    {
        $scopeConfig = $this->createMock(ConfigInterface::class);
        $scopeConfig->expects($this->once())
            ->method('saveConfig')
            ->with(RestrictInterface::XML_PATH_AUTHORIZED_RANGES, '203.0.113.10,192.0.2.2', 'default', 0);

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->once())->method('clean')->with(['config']);

        $restrict = $this->createStub(RestrictInterface::class);
        $restrict->method('getAllowedRanges')->willReturn(['203.0.113.10']);

        $tester = new CommandTester(new AddRestrictIp($scopeConfig, $restrict, $cacheManager, new IpRangeParser()));
        $exitCode = $tester->execute(['ip' => '203.0.113.10, 192.0.2.2, 192.0.2.2']);

        self::assertSame(Command::SUCCESS, $exitCode);
        self::assertStringContainsString('already exists', $tester->getDisplay());
    }

    public function testSkipsWriteAndCacheCleanWhenAllEntriesAlreadyExist(): void
    {
        $scopeConfig = $this->createMock(ConfigInterface::class);
        $scopeConfig->expects($this->never())->method('saveConfig');

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->never())->method('clean');

        $restrict = $this->createStub(RestrictInterface::class);
        $restrict->method('getAllowedRanges')->willReturn(['192.0.2.2']);

        $tester = new CommandTester(new AddRestrictIp($scopeConfig, $restrict, $cacheManager, new IpRangeParser()));
        $exitCode = $tester->execute(['ip' => '192.0.2.2']);

        self::assertSame(Command::SUCCESS, $exitCode);
        self::assertStringContainsString('No changes have been made', $tester->getDisplay());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidInputProvider(): array
    {
        return [
            'empty input' => [''],
            'whitespace only' => ['   '],
            'invalid ip token' => ['192.0.2.2, not-an-ip'],
            'invalid ipv4 prefix' => ['192.0.2.0/33'],
            'invalid ipv6 prefix' => ['2001:db8::/129'],
            'negative prefix' => ['192.0.2.0/-1'],
        ];
    }

    /**
     * @dataProvider invalidInputProvider
     */
    #[DataProvider('invalidInputProvider')]
    public function testRejectsInvalidInputWithoutWritingOrCleaningCache(string $input): void
    {
        $scopeConfig = $this->createMock(ConfigInterface::class);
        $scopeConfig->expects($this->never())->method('saveConfig');

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->never())->method('clean');

        $restrict = $this->createStub(RestrictInterface::class);
        $restrict->method('getAllowedRanges')->willReturn(['203.0.113.10']);

        $tester = new CommandTester(new AddRestrictIp($scopeConfig, $restrict, $cacheManager, new IpRangeParser()));
        $exitCode = $tester->execute(['ip' => $input]);

        self::assertSame(Command::FAILURE, $exitCode);
    }

    public function testReturnsFailureWithoutCacheCleanOnPersistenceException(): void
    {
        $scopeConfig = $this->createMock(ConfigInterface::class);
        $scopeConfig->expects($this->once())
            ->method('saveConfig')
            ->willThrowException(new RuntimeException('DB write failed'));

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->never())->method('clean');

        $restrict = $this->createStub(RestrictInterface::class);
        $restrict->method('getAllowedRanges')->willReturn([]);

        $tester = new CommandTester(new AddRestrictIp($scopeConfig, $restrict, $cacheManager, new IpRangeParser()));
        $exitCode = $tester->execute(['ip' => '192.0.2.2']);

        self::assertSame(Command::FAILURE, $exitCode);
        self::assertStringContainsString('DB write failed', $tester->getDisplay());
    }

    public function testReportsPartialSuccessAndReturnsFailureWhenCacheCleanThrows(): void
    {
        $scopeConfig = $this->createMock(ConfigInterface::class);
        $scopeConfig->expects($this->once())
            ->method('saveConfig')
            ->with(RestrictInterface::XML_PATH_AUTHORIZED_RANGES, '192.0.2.2', 'default', 0);

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->once())
            ->method('clean')
            ->with(['config'])
            ->willThrowException(new RuntimeException('Redis unreachable'));

        $restrict = $this->createStub(RestrictInterface::class);
        $restrict->method('getAllowedRanges')->willReturn([]);

        $tester = new CommandTester(new AddRestrictIp($scopeConfig, $restrict, $cacheManager, new IpRangeParser()));
        $exitCode = $tester->execute(['ip' => '192.0.2.2']);

        self::assertSame(Command::FAILURE, $exitCode);
        self::assertStringContainsString('was saved, but cleaning the config cache failed', $tester->getDisplay());
        self::assertStringContainsString('Redis unreachable', $tester->getDisplay());
    }
}
