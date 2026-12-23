<?php
/**
 * MageSpecialist
 *
 * NOTICE OF LICENSE
 *
 * This source file is subject to the Open Software License (OSL 3.0)
 * that is bundled with this package in the file LICENSE.txt.
 * It is also available through the world-wide-web at this URL:
 * http://opensource.org/licenses/osl-3.0.php
 * If you did not receive a copy of the license and are unable to
 * obtain it through the world-wide-web, please send an email
 * to info@magespecialist.it so we can send you a copy immediately.
 *
 * @category   MSP
 * @package    MSP_AdminRestriction
 * @copyright  Copyright (c) 2017 Skeeller srl (http://www.magespecialist.it)
 * @license    http://opensource.org/licenses/osl-3.0.php  Open Software License (OSL 3.0)
 */

namespace MSP\AdminRestriction\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\ObjectManager;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\App\State;
use Magento\Framework\HTTP\PhpEnvironment\Request;
use MSP\AdminRestriction\Api\RestrictInterface;

class Restrict implements RestrictInterface
{
    private IpRangeParser $ipRangeParser;

    public function __construct(
        private RequestInterface $request,
        private ScopeConfigInterface $scopeConfig,
        private State $appState,
        ?IpRangeParser $ipRangeParser = null
    ) {
        $this->ipRangeParser = $ipRangeParser ?? ObjectManager::getInstance()->get(IpRangeParser::class);
    }

    /**
     * Return true if IP is in range (supports IPv4 and IPv6 single addresses or CIDR ranges)
     * @param string|null $ipAddress
     * @param string|null $range
     * @return bool
     */
    public function isIpInRange($ipAddress, $range)
    {
        return $this->ipRangeParser->matches(
            $ipAddress === null ? null : (string) $ipAddress,
            $range === null ? null : (string) $range
        );
    }

    /**
     * Return true if IP is matched in a range list
     * @param string $ipAddress
     * @param array $ranges
     * @return bool
     */
    private function isMatchingIp($ipAddress, array $ranges)
    {
        foreach ($ranges as $range) {
            if ($this->isIpInRange($ipAddress, $range)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Return a list of configured authorized IP addresses and CIDR ranges
     * @return array
     */
    public function getAllowedRanges()
    {
        $ranges = $this->scopeConfig->getValue(RestrictInterface::XML_PATH_AUTHORIZED_RANGES);

        return $this->ipRangeParser->split($ranges === null ? null : (string) $ranges);
    }

    /**
     * Return true if IP restriction is enabled
     * @return bool
     */
    public function isEnabled()
    {
        return (bool) $this->scopeConfig->getValue(RestrictInterface::XML_PATH_ENABLED);
    }

    /**
     * Return true if current user is allowed to access backend
     * @return bool
     */
    public function isAllowed()
    {
        if ($this->appState->getMode() === State::MODE_DEVELOPER) {
            return false;
        }

        $ipAddress = $this->getClientIp();
        if ($ipAddress === '') {
            return false;
        }

        $allowedRanges = $this->getAllowedRanges();
        if ($allowedRanges === []) {
            return false;
        }

        return $this->isMatchingIp($ipAddress, $allowedRanges);
    }

    /**
     * Return the client IP the web server reports in REMOTE_ADDR.
     *
     * Deliberately not Magento's RemoteAddress: since 2.4.9 it returns the first X-Forwarded-For IP, and
     * modules can add other headers to it. The client controls all of those headers. Behind a proxy or CDN,
     * the web server must resolve the real client into REMOTE_ADDR (for example with mod_remoteip).
     *
     * @return string
     */
    private function getClientIp(): string
    {
        if (!$this->request instanceof Request) {
            return '';
        }

        return (string) $this->request->getServer('REMOTE_ADDR', '');
    }
}
