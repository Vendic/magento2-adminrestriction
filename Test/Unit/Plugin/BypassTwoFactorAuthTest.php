<?php

/**
 * @copyright   Copyright (c) Vendic B.V https://vendic.nl/
 */
declare(strict_types=1);

namespace MSP\AdminRestriction\Test\Unit\Plugin;

use Magento\TwoFactorAuth\Model\TfaSession;
use MSP\AdminRestriction\Api\RestrictInterface;
use MSP\AdminRestriction\Plugin\BypassTwoFactorAuth;
use MSP\SecuritySuiteCommon\Api\AlertInterface;
use PHPUnit\Framework\TestCase;

class BypassTwoFactorAuthTest extends TestCase
{
    public function testPreservesAlreadyGrantedResultWithoutCheckingRestrict(): void
    {
        $alert = $this->createMock(AlertInterface::class);
        $alert->expects($this->never())->method('event');

        $restrict = $this->createMock(RestrictInterface::class);
        $restrict->expects($this->never())->method('isEnabled');
        $restrict->expects($this->never())->method('isAllowed');

        $plugin = new BypassTwoFactorAuth($alert, $restrict);
        $tfaSession = $this->createStub(TfaSession::class);

        self::assertTrue($plugin->afterIsGranted($tfaSession, true));
    }

    public function testDoesNotBypassWhenAdminRestrictionIsDisabled(): void
    {
        $alert = $this->createMock(AlertInterface::class);
        $alert->expects($this->never())->method('event');

        $restrict = $this->createMock(RestrictInterface::class);
        $restrict->expects($this->once())->method('isEnabled')->willReturn(false);
        $restrict->expects($this->never())->method('isAllowed');

        $plugin = new BypassTwoFactorAuth($alert, $restrict);
        $tfaSession = $this->createStub(TfaSession::class);

        self::assertFalse($plugin->afterIsGranted($tfaSession, false));
    }

    public function testBypassesWhenEnabledAndIpIsAllowed(): void
    {
        $alert = $this->createMock(AlertInterface::class);
        $alert->expects($this->once())
            ->method('event')
            ->with(
                'MSP_AdminRestriction',
                'Bypassed two factor authentication, IP is on whitelist',
                AlertInterface::LEVEL_INFO
            );

        $restrict = $this->createStub(RestrictInterface::class);
        $restrict->method('isEnabled')->willReturn(true);
        $restrict->method('isAllowed')->willReturn(true);

        $plugin = new BypassTwoFactorAuth($alert, $restrict);
        $tfaSession = $this->createStub(TfaSession::class);

        self::assertTrue($plugin->afterIsGranted($tfaSession, false));
    }

    public function testRequiresTwoFactorAuthWhenEnabledAndIpIsDenied(): void
    {
        $alert = $this->createMock(AlertInterface::class);
        $alert->expects($this->once())
            ->method('event')
            ->with(
                'MSP_AdminRestriction',
                '2FA needed, IP is not on the whitelist',
                AlertInterface::LEVEL_WARNING
            );

        $restrict = $this->createStub(RestrictInterface::class);
        $restrict->method('isEnabled')->willReturn(true);
        $restrict->method('isAllowed')->willReturn(false);

        $plugin = new BypassTwoFactorAuth($alert, $restrict);
        $tfaSession = $this->createStub(TfaSession::class);

        self::assertFalse($plugin->afterIsGranted($tfaSession, false));
    }
}
