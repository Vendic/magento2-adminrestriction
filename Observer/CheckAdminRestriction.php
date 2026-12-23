<?php

declare(strict_types=1);

namespace MSP\AdminRestriction\Observer;

use Magento\Framework\App\Action\Action;
use Magento\Framework\App\ActionFlag;
use Magento\Framework\App\ActionInterface;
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
    public const XML_PATH_CONFIG_ENABLE = 'twofactorauth/general/enable';

    private State $appState;
    private ActionFlag $actionFlag;

    /**
     * Optional trailing dependencies default via ObjectManager to preserve constructor
     * backward compatibility for any caller instantiating this observer with 5 arguments.
     */
    public function __construct(
        private RestrictInterface $restrict,
        private AlertInterface $securitySuite,
        private LockDownInterface $lockDown,
        private Manager $moduleManager,
        private ScopeConfigInterface $scopeConfig,
        ?State $appState = null,
        ?ActionFlag $actionFlag = null
    ) {
        $this->appState = $appState ?? ObjectManager::getInstance()->get(State::class);
        $this->actionFlag = $actionFlag ?? ObjectManager::getInstance()->get(ActionFlag::class);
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
        $message = __('Unauthorized access attempt');

        if ($action instanceof Action) {
            $this->lockDown->doActionLockdown($action, $message);
            return;
        }

        // Support modern Magento 2.4 ActionInterface controllers without triggering TypeError
        // against LockDownInterface::doActionLockdown(Action $action, ...).
        /** @phpstan-ignore argument.type (Magento core ActionFlag::set() PHPDoc says string, core passes bool) */
        $this->actionFlag->set('', ActionInterface::FLAG_NO_DISPATCH, true);
        $this->lockDown->doHttpLockdown($message);
    }
}
