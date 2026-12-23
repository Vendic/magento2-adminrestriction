<?php

/**
 * @copyright   Copyright (c) Vendic B.V https://vendic.nl/
 */
declare(strict_types=1);

namespace MSP\AdminRestriction\Test\Unit\Observer;

use Magento\Framework\App\Action\Action;
use Magento\Framework\App\ActionFlag;
use Magento\Framework\App\ActionInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\State;
use Magento\Framework\Event\Observer;
use Magento\Framework\Module\Manager;
use MSP\AdminRestriction\Api\RestrictInterface;
use MSP\AdminRestriction\Observer\CheckAdminRestriction;
use MSP\SecuritySuiteCommon\Api\AlertInterface;
use MSP\SecuritySuiteCommon\Api\LockDownInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class CheckAdminRestrictionTest extends TestCase
{
    public function testSkipsLockdownInDeveloperMode(): void
    {
        $lockDown = $this->createMock(LockDownInterface::class);
        $lockDown->expects($this->never())->method('doActionLockdown');
        $lockDown->expects($this->never())->method('doHttpLockdown');

        $actionFlag = $this->createMock(ActionFlag::class);
        $actionFlag->expects($this->never())->method('set');

        $observer = $this->createObserver(
            mode: State::MODE_DEVELOPER,
            tfaModuleEnabled: false,
            markShustEnabled: false,
            tfaConfigEnabled: false,
            restrictEnabled: true,
            ipAllowed: false,
            lockDown: $lockDown,
            actionFlag: $actionFlag
        );

        $observer->execute($this->createEventObserver($this->createStub(Action::class), false));
    }

    public function testDefersToTwoFactorAuthWhenTfaModuleEnabledAndMarkShustAbsent(): void
    {
        $lockDown = $this->createMock(LockDownInterface::class);
        $lockDown->expects($this->never())->method('doActionLockdown');
        $lockDown->expects($this->never())->method('doHttpLockdown');

        $observer = $this->createObserver(
            mode: State::MODE_PRODUCTION,
            tfaModuleEnabled: true,
            markShustEnabled: false,
            tfaConfigEnabled: false,
            restrictEnabled: true,
            ipAllowed: false,
            lockDown: $lockDown
        );

        $observer->execute($this->createEventObserver($this->createStub(ActionInterface::class), false));
    }

    public function testDefersToTwoFactorAuthWhenMarkShustKeepsTfaEnabled(): void
    {
        $lockDown = $this->createMock(LockDownInterface::class);
        $lockDown->expects($this->never())->method('doActionLockdown');
        $lockDown->expects($this->never())->method('doHttpLockdown');

        $scopeConfig = $this->createMock(ScopeConfigInterface::class);
        $scopeConfig->expects($this->once())
            ->method('isSetFlag')
            ->with(CheckAdminRestriction::XML_PATH_CONFIG_ENABLE)
            ->willReturn(true);

        $observer = $this->createObserver(
            mode: State::MODE_PRODUCTION,
            tfaModuleEnabled: true,
            markShustEnabled: true,
            tfaConfigEnabled: true,
            restrictEnabled: true,
            ipAllowed: false,
            lockDown: $lockDown,
            scopeConfig: $scopeConfig
        );

        $observer->execute($this->createEventObserver($this->createStub(ActionInterface::class), false));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function enforcedModeProvider(): array
    {
        return [
            'default mode' => [State::MODE_DEFAULT],
            'production mode' => [State::MODE_PRODUCTION],
        ];
    }

    /**
     * @dataProvider enforcedModeProvider
     */
    #[DataProvider('enforcedModeProvider')]
    public function testLocksDownLegacyActionControllerWhenTfaDisabledViaMarkShust(string $mode): void
    {
        $action = $this->createStub(Action::class);

        $alert = $this->createMock(AlertInterface::class);
        $alert->expects($this->once())
            ->method('event')
            ->with('MSP_AdminRestriction', 'Unauthorized access attempt', AlertInterface::LEVEL_WARNING);

        $lockDown = $this->createMock(LockDownInterface::class);
        $lockDown->expects($this->once())
            ->method('doActionLockdown')
            ->with($this->identicalTo($action), $this->anything());
        $lockDown->expects($this->never())->method('doHttpLockdown');

        $actionFlag = $this->createMock(ActionFlag::class);
        $actionFlag->expects($this->never())->method('set');

        $scopeConfig = $this->createMock(ScopeConfigInterface::class);
        $scopeConfig->expects($this->once())
            ->method('isSetFlag')
            ->with(CheckAdminRestriction::XML_PATH_CONFIG_ENABLE)
            ->willReturn(false);

        $observer = $this->createObserver(
            mode: $mode,
            tfaModuleEnabled: true,
            markShustEnabled: true,
            tfaConfigEnabled: false,
            restrictEnabled: true,
            ipAllowed: false,
            lockDown: $lockDown,
            alert: $alert,
            scopeConfig: $scopeConfig,
            actionFlag: $actionFlag
        );

        $observer->execute($this->createEventObserver($action, true));
    }

    /**
     * @dataProvider enforcedModeProvider
     */
    #[DataProvider('enforcedModeProvider')]
    public function testLocksDownModernActionInterfaceControllerWithoutTypeError(string $mode): void
    {
        $action = $this->createStub(ActionInterface::class);

        $alert = $this->createMock(AlertInterface::class);
        $alert->expects($this->once())
            ->method('event')
            ->with('MSP_AdminRestriction', 'Unauthorized access attempt', AlertInterface::LEVEL_WARNING);

        $lockDown = $this->createMock(LockDownInterface::class);
        $lockDown->expects($this->never())->method('doActionLockdown');
        $lockDown->expects($this->once())->method('doHttpLockdown');

        $actionFlag = $this->createMock(ActionFlag::class);
        $actionFlag->expects($this->once())
            ->method('set')
            ->with('', ActionInterface::FLAG_NO_DISPATCH, true);

        $observer = $this->createObserver(
            mode: $mode,
            tfaModuleEnabled: false,
            markShustEnabled: false,
            tfaConfigEnabled: false,
            restrictEnabled: true,
            ipAllowed: false,
            lockDown: $lockDown,
            alert: $alert,
            actionFlag: $actionFlag
        );

        $observer->execute($this->createEventObserver($action, true));
    }

    public function testLocksDownSafelyWhenControllerActionIsMissingFromEvent(): void
    {
        $lockDown = $this->createMock(LockDownInterface::class);
        $lockDown->expects($this->never())->method('doActionLockdown');
        $lockDown->expects($this->once())->method('doHttpLockdown');

        $actionFlag = $this->createMock(ActionFlag::class);
        $actionFlag->expects($this->once())
            ->method('set')
            ->with('', ActionInterface::FLAG_NO_DISPATCH, true);

        $observer = $this->createObserver(
            mode: State::MODE_PRODUCTION,
            tfaModuleEnabled: false,
            markShustEnabled: false,
            tfaConfigEnabled: false,
            restrictEnabled: true,
            ipAllowed: false,
            lockDown: $lockDown,
            actionFlag: $actionFlag
        );

        $observer->execute($this->createEventObserver(null, true));
    }

    public function testAllowsWhitelistedIpWhenTwoFactorAuthDisabledViaMarkShust(): void
    {
        $lockDown = $this->createMock(LockDownInterface::class);
        $lockDown->expects($this->never())->method('doActionLockdown');
        $lockDown->expects($this->never())->method('doHttpLockdown');

        $observer = $this->createObserver(
            mode: State::MODE_PRODUCTION,
            tfaModuleEnabled: true,
            markShustEnabled: true,
            tfaConfigEnabled: false,
            restrictEnabled: true,
            ipAllowed: true,
            lockDown: $lockDown
        );

        $observer->execute($this->createEventObserver($this->createStub(ActionInterface::class), false));
    }

    public function testSkipsLockdownWhenAdminRestrictionIsDisabled(): void
    {
        $lockDown = $this->createMock(LockDownInterface::class);
        $lockDown->expects($this->never())->method('doActionLockdown');
        $lockDown->expects($this->never())->method('doHttpLockdown');

        $observer = $this->createObserver(
            mode: State::MODE_PRODUCTION,
            tfaModuleEnabled: true,
            markShustEnabled: true,
            tfaConfigEnabled: false,
            restrictEnabled: false,
            ipAllowed: false,
            lockDown: $lockDown
        );

        $observer->execute($this->createEventObserver($this->createStub(ActionInterface::class), false));
    }

    private function createObserver(
        string $mode,
        bool $tfaModuleEnabled,
        bool $markShustEnabled,
        bool $tfaConfigEnabled,
        bool $restrictEnabled,
        bool $ipAllowed,
        LockDownInterface $lockDown,
        ?AlertInterface $alert = null,
        ?ScopeConfigInterface $scopeConfig = null,
        ?ActionFlag $actionFlag = null
    ): CheckAdminRestriction {
        $restrict = $this->createStub(RestrictInterface::class);
        $restrict->method('isEnabled')->willReturn($restrictEnabled);
        $restrict->method('isAllowed')->willReturn($ipAllowed);

        $moduleManager = $this->createStub(Manager::class);
        $moduleManager->method('isEnabled')->willReturnCallback(
            static fn (string $module): bool => match ($module) {
                'Magento_TwoFactorAuth' => $tfaModuleEnabled,
                'MarkShust_DisableTwoFactorAuth' => $markShustEnabled,
                default => false,
            }
        );

        if ($scopeConfig === null) {
            $scopeConfig = $this->createStub(ScopeConfigInterface::class);
            $scopeConfig->method('isSetFlag')->willReturnCallback(
                static fn (string $path): bool => $path === CheckAdminRestriction::XML_PATH_CONFIG_ENABLE
                    ? $tfaConfigEnabled
                    : false
            );
        }

        $appState = $this->createStub(State::class);
        $appState->method('getMode')->willReturn($mode);

        return new CheckAdminRestriction(
            $restrict,
            $alert ?? $this->createStub(AlertInterface::class),
            $lockDown,
            $moduleManager,
            $scopeConfig,
            $appState,
            $actionFlag ?? $this->createStub(ActionFlag::class)
        );
    }

    private function createEventObserver(?object $action, bool $expectControllerLookup): Observer
    {
        if ($expectControllerLookup) {
            $eventObserver = $this->createMock(Observer::class);
            $eventObserver->expects($this->once())
                ->method('getData')
                ->with('controller_action')
                ->willReturn($action);

            return $eventObserver;
        }

        $eventObserver = $this->createStub(Observer::class);
        $eventObserver->method('getData')->willReturnCallback(
            static fn (?string $key = null): mixed => $key === 'controller_action' ? $action : null
        );

        return $eventObserver;
    }
}
