<?php

/**
 * @copyright   Copyright (c) Vendic B.V https://vendic.nl/
 */
declare(strict_types=1);

namespace MSP\AdminRestriction\Test\Unit\Observer;

use Magento\Framework\App\Action\Action;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\State;
use Magento\Framework\Event\Observer;
use Magento\Framework\Module\Manager;
use MSP\AdminRestriction\Api\RestrictInterface;
use MSP\AdminRestriction\Observer\CheckAdminRestriction;
use MSP\SecuritySuiteCommon\Api\AlertInterface;
use MSP\SecuritySuiteCommon\Api\LockDownInterface;
use PHPUnit\Framework\TestCase;

class CheckAdminRestrictionTest extends TestCase
{
    public function testSkipsLockdownInDeveloperMode(): void
    {
        $lockDown = $this->createMock(LockDownInterface::class);
        $lockDown->expects($this->never())->method('doActionLockdown');

        $observer = $this->createObserver(
            mode: State::MODE_DEVELOPER,
            tfaModuleEnabled: false,
            markShustEnabled: false,
            tfaConfigEnabled: false,
            restrictEnabled: true,
            ipAllowed: false,
            lockDown: $lockDown
        );

        $observer->execute($this->createEventObserver());
    }

    public function testDefersToTwoFactorAuthWhenTfaModuleEnabledAndMarkShustAbsent(): void
    {
        $lockDown = $this->createMock(LockDownInterface::class);
        $lockDown->expects($this->never())->method('doActionLockdown');

        $observer = $this->createObserver(
            mode: State::MODE_PRODUCTION,
            tfaModuleEnabled: true,
            markShustEnabled: false,
            tfaConfigEnabled: false,
            restrictEnabled: true,
            ipAllowed: false,
            lockDown: $lockDown
        );

        $observer->execute($this->createEventObserver());
    }

    public function testDefersToTwoFactorAuthWhenMarkShustKeepsTfaEnabled(): void
    {
        $lockDown = $this->createMock(LockDownInterface::class);
        $lockDown->expects($this->never())->method('doActionLockdown');

        $observer = $this->createObserver(
            mode: State::MODE_PRODUCTION,
            tfaModuleEnabled: true,
            markShustEnabled: true,
            tfaConfigEnabled: true,
            restrictEnabled: true,
            ipAllowed: false,
            lockDown: $lockDown
        );

        $observer->execute($this->createEventObserver());
    }

    public function testLocksDownDeniedIpWhenTwoFactorAuthDisabledViaMarkShust(): void
    {
        $alert = $this->createMock(AlertInterface::class);
        $alert->expects($this->once())
            ->method('event')
            ->with('MSP_AdminRestriction', 'Unauthorized access attempt', AlertInterface::LEVEL_WARNING);

        $lockDown = $this->createMock(LockDownInterface::class);
        $lockDown->expects($this->once())->method('doActionLockdown');

        $observer = $this->createObserver(
            mode: State::MODE_PRODUCTION,
            tfaModuleEnabled: true,
            markShustEnabled: true,
            tfaConfigEnabled: false,
            restrictEnabled: true,
            ipAllowed: false,
            lockDown: $lockDown,
            alert: $alert
        );

        $observer->execute($this->createEventObserver());
    }

    public function testAllowsWhitelistedIpWhenTwoFactorAuthDisabledViaMarkShust(): void
    {
        $lockDown = $this->createMock(LockDownInterface::class);
        $lockDown->expects($this->never())->method('doActionLockdown');

        $observer = $this->createObserver(
            mode: State::MODE_PRODUCTION,
            tfaModuleEnabled: true,
            markShustEnabled: true,
            tfaConfigEnabled: false,
            restrictEnabled: true,
            ipAllowed: true,
            lockDown: $lockDown
        );

        $observer->execute($this->createEventObserver());
    }

    public function testSkipsLockdownWhenAdminRestrictionIsDisabled(): void
    {
        $lockDown = $this->createMock(LockDownInterface::class);
        $lockDown->expects($this->never())->method('doActionLockdown');

        $observer = $this->createObserver(
            mode: State::MODE_PRODUCTION,
            tfaModuleEnabled: true,
            markShustEnabled: true,
            tfaConfigEnabled: false,
            restrictEnabled: false,
            ipAllowed: false,
            lockDown: $lockDown
        );

        $observer->execute($this->createEventObserver());
    }

    public function testLocksDownDeniedIpWhenTfaModuleIsDisabled(): void
    {
        $lockDown = $this->createMock(LockDownInterface::class);
        $lockDown->expects($this->once())->method('doActionLockdown');

        $observer = $this->createObserver(
            mode: State::MODE_PRODUCTION,
            tfaModuleEnabled: false,
            markShustEnabled: false,
            tfaConfigEnabled: false,
            restrictEnabled: true,
            ipAllowed: false,
            lockDown: $lockDown
        );

        $observer->execute($this->createEventObserver());
    }

    private function createObserver(
        string $mode,
        bool $tfaModuleEnabled,
        bool $markShustEnabled,
        bool $tfaConfigEnabled,
        bool $restrictEnabled,
        bool $ipAllowed,
        LockDownInterface $lockDown,
        ?AlertInterface $alert = null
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

        $scopeConfig = $this->createStub(ScopeConfigInterface::class);
        $scopeConfig->method('isSetFlag')->willReturn($tfaConfigEnabled);

        $appState = $this->createStub(State::class);
        $appState->method('getMode')->willReturn($mode);

        return new CheckAdminRestriction(
            $restrict,
            $alert ?? $this->createStub(AlertInterface::class),
            $lockDown,
            $moduleManager,
            $scopeConfig,
            $appState
        );
    }

    private function createEventObserver(): Observer
    {
        $action = $this->createStub(Action::class);
        $eventObserver = $this->createStub(Observer::class);
        $eventObserver->method('getData')->willReturn($action);

        return $eventObserver;
    }
}
