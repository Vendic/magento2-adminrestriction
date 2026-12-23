<?php

declare(strict_types=1);

namespace MSP\AdminRestriction\Observer;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\ObjectManager;
use Magento\Framework\App\State;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Magento\Framework\Module\Manager;
use MSP\AdminRestriction\Api\RestrictInterface;
use MSP\SecuritySuiteCommon\Api\AlertInterface;
use MSP\SecuritySuiteCommon\Api\LockDownInterface;

class CheckAdminRestriction implements ObserverInterface
{
    private const XML_PATH_CONFIG_ENABLE = 'twofactorauth/general/enable';

    private State $appState;

    public function __construct(
        private RestrictInterface $restrict,
        private AlertInterface $securitySuite,
        private LockDownInterface $lockDown,
        private Manager $moduleManager,
        private ScopeConfigInterface $scopeConfig,
        ?State $appState = null
    ) {
        $this->appState = $appState ?? ObjectManager::getInstance()->get(State::class);
    }

    public function execute(Observer $observer): void
    {
        if ($this->appState->getMode() === State::MODE_DEVELOPER) {
            return;
        }

        // When 2FA is active we do not lock down here; whitelisted IPs skip 2FA in
        // \MSP\AdminRestriction\Plugin\BypassTwoFactorAuth.
        if ($this->isTwoFactorAuthActive()) {
            return;
        }

        if ($this->restrict->isEnabled() === false) {
            return;
        }

        // Enforce IP whitelist when 2FA is disabled (module disabled or turned off via
        // markshust/magento2-module-disabletwofactorauth).
        if ($this->restrict->isAllowed()) {
            return;
        }

        $this->restrictAdmin($observer);
    }

    private function isTwoFactorAuthActive(): bool
    {
        if (!$this->moduleManager->isEnabled('Magento_TwoFactorAuth')) {
            return false;
        }

        if (!$this->moduleManager->isEnabled('MarkShust_DisableTwoFactorAuth')) {
            return true;
        }

        return $this->scopeConfig->isSetFlag(self::XML_PATH_CONFIG_ENABLE);
    }

    private function restrictAdmin(Observer $observer): void
    {
        $this->securitySuite->event(
            'MSP_AdminRestriction',
            'Unauthorized access attempt',
            AlertInterface::LEVEL_WARNING
        );

        $action = $observer->getData('controller_action');
        $this->lockDown->doActionLockdown($action, __('Unauthorized access attempt'));
    }
}
