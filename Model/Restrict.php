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
use Magento\Framework\App\RequestInterface;
use Magento\Framework\App\State;
use Magento\Framework\HTTP\PhpEnvironment\Request;
use MSP\AdminRestriction\Api\RestrictInterface;

class Restrict implements RestrictInterface
{
    public function __construct(
        private RequestInterface $request,
        private ScopeConfigInterface $scopeConfig,
        private State $appState
    ) {
    }

    /**
     * Return true if IP is in range (supports IPv4 and IPv6 single addresses or CIDR ranges)
     * @param string|null $ipAddress
     * @param string|null $range
     * @return bool
     */
    public function isIpInRange($ipAddress, $range)
    {
        $ipAddress = trim((string) $ipAddress);
        $range = trim((string) $range);

        if ($ipAddress === '' || $range === '') {
            return false;
        }

        $ipBin = @inet_pton($ipAddress);
        if ($ipBin === false) {
            return false;
        }

        $parts = explode('/', $range, 2);
        $subnet = trim($parts[0]);
        $subnetBin = @inet_pton($subnet);

        if ($subnetBin === false || strlen($ipBin) !== strlen($subnetBin)) {
            return false;
        }

        $maxBits = strlen($ipBin) * 8;

        if (count($parts) === 1) {
            $prefixLength = $maxBits;
        } else {
            $rawPrefix = trim($parts[1]);
            if ($rawPrefix === '' || !ctype_digit($rawPrefix)) {
                return false;
            }

            $prefixLength = (int) $rawPrefix;
            if ($prefixLength < 0 || $prefixLength > $maxBits) {
                return false;
            }
        }

        return $this->matchesPrefix($ipBin, $subnetBin, $prefixLength);
    }

    /**
     * Compare two binary IP addresses against a validated CIDR prefix length.
     *
     * @param string $ipBin
     * @param string $subnetBin
     * @param int $prefixLength
     * @return bool
     */
    private function matchesPrefix(string $ipBin, string $subnetBin, int $prefixLength): bool
    {
        $fullBytes = intdiv($prefixLength, 8);
        $remainingBits = $prefixLength % 8;

        if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($subnetBin, 0, $fullBytes)) {
            return false;
        }

        if ($remainingBits === 0) {
            return true;
        }

        $mask = (~(0xFF >> $remainingBits)) & 0xFF;

        return (ord($ipBin[$fullBytes]) & $mask) === (ord($subnetBin[$fullBytes]) & $mask);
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
     * Return a list of allowed IPs
     * @return array
     */
    public function getAllowedRanges()
    {
        $ranges = trim((string) $this->scopeConfig->getValue(RestrictInterface::XML_PATH_AUTHORIZED_RANGES));
        if ($ranges === '') {
            return [];
        }

        $parts = preg_split('/[\s,;]+/', $ranges, -1, PREG_SPLIT_NO_EMPTY);

        return is_array($parts) ? $parts : [];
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
