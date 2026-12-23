<?php

/**
 * @copyright   Copyright (c) Vendic B.V https://vendic.nl/
 */
declare(strict_types=1);

namespace MSP\AdminRestriction\Test\Unit\Command;

use Magento\Config\Model\ResourceModel\Config as ConfigResource;
use Magento\Framework\App\Cache\Manager;
use Magento\Framework\App\Config\ConfigResource\ConfigInterface;
use MSP\AdminRestriction\Api\RestrictInterface;
use MSP\AdminRestriction\Command\RestrictIp;
use MSP\AdminRestriction\Model\IpRangeParser;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

class RestrictIpTest extends TestCase
{
    public function testDisableSetsEnabledToZeroAndCleansConfigCache(): void
    {
        $config = $this->createMock(ConfigInterface::class);
        $config->expects($this->once())
            ->method('saveConfig')
            ->with(RestrictInterface::XML_PATH_ENABLED, '0', 'default', 0);

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->once())->method('clean')->with(['config']);

        $tester = new CommandTester(new RestrictIp($config, $cacheManager, new IpRangeParser(), $this->createRestrictStub(true, ['192.0.2.2'])));
        $exitCode = $tester->execute(['ip' => ' disable ']);

        self::assertSame(Command::SUCCESS, $exitCode);
    }

    public function testDisableSkipsWriteAndCacheCleanWhenAlreadyDisabled(): void
    {
        $config = $this->createMock(ConfigInterface::class);
        $config->expects($this->never())->method('saveConfig');

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->never())->method('clean');

        $tester = new CommandTester(new RestrictIp($config, $cacheManager, new IpRangeParser(), $this->createRestrictStub(false, ['192.0.2.2'])));
        $exitCode = $tester->execute(['ip' => 'disable']);

        self::assertSame(Command::SUCCESS, $exitCode);
        self::assertStringContainsString('already disabled', $tester->getDisplay());
    }

    public function testReplacesNormalizedListAndEnablesAtomicallyInsideTransaction(): void
    {
        $config = $this->createMock(ConfigResource::class);
        $config->expects($this->once())->method('beginTransaction');
        $config->expects($this->once())->method('commit');
        $config->expects($this->never())->method('rollBack');

        $savedCalls = [];
        $config->expects($this->exactly(2))
            ->method('saveConfig')
            ->willReturnCallback(function (string $path, mixed $value, string $scope, int $scopeId) use (&$savedCalls, $config): ConfigResource {
                $savedCalls[] = [$path, $value, $scope, $scopeId];
                return $config;
            });

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->once())->method('clean')->with(['config']);

        $tester = new CommandTester(new RestrictIp($config, $cacheManager, new IpRangeParser(), $this->createRestrictStub(false, [])));
        $exitCode = $tester->execute(['ip' => ' 192.0.2.2 , 192.0.2.0/24 , 192.0.2.2 ; 2001:db8::/32 ']);

        self::assertSame(Command::SUCCESS, $exitCode);
        self::assertSame([
            [RestrictInterface::XML_PATH_AUTHORIZED_RANGES, '192.0.2.2,192.0.2.0/24,2001:db8::/32', 'default', 0],
            [RestrictInterface::XML_PATH_ENABLED, '1', 'default', 0],
        ], $savedCalls);
    }

    public function testReplaceSkipsWriteAndCacheCleanWhenAlreadyEnabledWithSameRanges(): void
    {
        $config = $this->createMock(ConfigResource::class);
        $config->expects($this->never())->method('beginTransaction');
        $config->expects($this->never())->method('saveConfig');

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->never())->method('clean');

        $restrict = $this->createRestrictStub(true, ['192.0.2.2', '2001:db8::/32']);
        $tester = new CommandTester(new RestrictIp($config, $cacheManager, new IpRangeParser(), $restrict));
        $exitCode = $tester->execute(['ip' => ' 192.0.2.2 , 2001:db8::/32 ']);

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
            'invalid ip' => ['192.0.2.2, invalid'],
            'invalid cidr' => ['192.0.2.0/99'],
        ];
    }

    /**
     * @dataProvider invalidInputProvider
     */
    #[DataProvider('invalidInputProvider')]
    public function testRejectsInvalidInputWithoutDatabaseWritesOrCacheClean(string $input): void
    {
        $config = $this->createMock(ConfigResource::class);
        $config->expects($this->never())->method('beginTransaction');
        $config->expects($this->never())->method('saveConfig');

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->never())->method('clean');

        $tester = new CommandTester(new RestrictIp($config, $cacheManager, new IpRangeParser(), $this->createRestrictStub(false, [])));
        $exitCode = $tester->execute(['ip' => $input]);

        self::assertSame(Command::FAILURE, $exitCode);
    }

    public function testRollsBackTransactionAndReturnsFailureWhenSecondSaveFails(): void
    {
        $config = $this->createMock(ConfigResource::class);
        $config->expects($this->once())->method('beginTransaction');
        $config->expects($this->never())->method('commit');
        $config->expects($this->once())->method('rollBack');

        $callCount = 0;
        $config->expects($this->exactly(2))
            ->method('saveConfig')
            ->willReturnCallback(function () use (&$callCount, $config): ConfigResource {
                $callCount++;
                if ($callCount === 2) {
                    throw new RuntimeException('Constraint failure');
                }
                return $config;
            });

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->never())->method('clean');

        $tester = new CommandTester(new RestrictIp($config, $cacheManager, new IpRangeParser(), $this->createRestrictStub(false, [])));
        $exitCode = $tester->execute(['ip' => '192.0.2.2']);

        self::assertSame(Command::FAILURE, $exitCode);
        self::assertStringContainsString('Constraint failure', $tester->getDisplay());
    }

    public function testReturnsFailureWhenDisableSaveThrows(): void
    {
        $config = $this->createMock(ConfigInterface::class);
        $config->expects($this->once())
            ->method('saveConfig')
            ->willThrowException(new RuntimeException('Cannot save'));

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->never())->method('clean');

        $tester = new CommandTester(new RestrictIp($config, $cacheManager, new IpRangeParser(), $this->createRestrictStub(true, ['192.0.2.2'])));
        $exitCode = $tester->execute(['ip' => 'disable']);

        self::assertSame(Command::FAILURE, $exitCode);
        self::assertStringContainsString('Cannot save', $tester->getDisplay());
    }

    public function testReportsPartialSuccessWhenCacheCleanFailsAfterReplace(): void
    {
        $config = $this->createMock(ConfigResource::class);
        $config->expects($this->once())->method('beginTransaction');
        $config->expects($this->once())->method('commit');
        $config->expects($this->never())->method('rollBack');
        $config->expects($this->exactly(2))->method('saveConfig')->willReturnSelf();

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->once())
            ->method('clean')
            ->with(['config'])
            ->willThrowException(new RuntimeException('Cache backend down'));

        $tester = new CommandTester(new RestrictIp($config, $cacheManager, new IpRangeParser(), $this->createRestrictStub(false, [])));
        $exitCode = $tester->execute(['ip' => '192.0.2.2']);

        self::assertSame(Command::FAILURE, $exitCode);
        self::assertStringContainsString('Configuration was saved, but cleaning the config cache failed', $tester->getDisplay());
        self::assertStringContainsString('Cache backend down', $tester->getDisplay());
    }

    public function testReportsPartialSuccessWhenCacheCleanFailsAfterDisable(): void
    {
        $config = $this->createMock(ConfigInterface::class);
        $config->expects($this->once())->method('saveConfig');

        $cacheManager = $this->createMock(Manager::class);
        $cacheManager->expects($this->once())
            ->method('clean')
            ->with(['config'])
            ->willThrowException(new RuntimeException('Cache backend down'));

        $tester = new CommandTester(new RestrictIp($config, $cacheManager, new IpRangeParser(), $this->createRestrictStub(true, ['192.0.2.2'])));
        $exitCode = $tester->execute(['ip' => 'disable']);

        self::assertSame(Command::FAILURE, $exitCode);
        self::assertStringContainsString('Configuration was saved, but cleaning the config cache failed', $tester->getDisplay());
    }

    /**
     * @param string[] $ranges
     */
    private function createRestrictStub(bool $enabled, array $ranges): RestrictInterface
    {
        $restrict = $this->createStub(RestrictInterface::class);
        $restrict->method('isEnabled')->willReturn($enabled);
        $restrict->method('getAllowedRanges')->willReturn($ranges);

        return $restrict;
    }
}
