<?php

/**
 * @copyright   Copyright (c) Vendic B.V https://vendic.nl/
 */
declare(strict_types=1);

namespace MSP\AdminRestriction\Model;

use InvalidArgumentException;

class IpRangeParser
{
    /**
     * Split raw comma/semicolon/whitespace-separated IP/CIDR config into non-empty tokens.
     *
     * @param string|null $raw
     * @return string[]
     */
    public function split(?string $raw): array
    {
        $trimmed = trim((string) $raw);
        if ($trimmed === '') {
            return [];
        }

        $parts = preg_split('/[\s,;]+/', $trimmed, -1, PREG_SPLIT_NO_EMPTY);

        return is_array($parts) ? $parts : [];
    }

    /**
     * Validate a single IPv4/IPv6 address or CIDR range.
     *
     * @param string $range
     * @return bool
     */
    public function isValidRange(string $range): bool
    {
        return $this->parseRange($range) !== null;
    }

    /**
     * Parse and validate a raw list of IPv4/IPv6 addresses or CIDR ranges, deduplicating in order.
     *
     * @param string $raw
     * @return string[]
     * @throws InvalidArgumentException
     */
    public function parseValidated(string $raw): array
    {
        $tokens = $this->split($raw);
        if ($tokens === []) {
            throw new InvalidArgumentException('IP list cannot be empty.');
        }

        $validated = [];
        foreach ($tokens as $token) {
            if (!$this->isValidRange($token)) {
                throw new InvalidArgumentException(sprintf('Invalid IP address or CIDR range: %s', $token));
            }
            if (!in_array($token, $validated, true)) {
                $validated[] = $token;
            }
        }

        return $validated;
    }

    /**
     * Return true if the IP address matches the given single IP or CIDR range (IPv4 or IPv6).
     *
     * @param string|null $ipAddress
     * @param string|null $range
     * @return bool
     */
    public function matches(?string $ipAddress, ?string $range): bool
    {
        $ipAddress = trim((string) $ipAddress);
        if ($ipAddress === '') {
            return false;
        }

        $ipBin = @inet_pton($ipAddress);
        if ($ipBin === false) {
            return false;
        }

        $parsed = $this->parseRange((string) $range);
        if ($parsed === null) {
            return false;
        }

        [$subnetBin, $prefixLength] = $parsed;
        if (strlen($ipBin) !== strlen($subnetBin)) {
            return false;
        }

        return $this->matchesPrefix($ipBin, $subnetBin, $prefixLength);
    }

    /**
     * Parse a single IPv4/IPv6 address or CIDR range into [binarySubnet, prefixLength].
     *
     * @param string $range
     * @return array{string, int}|null
     */
    private function parseRange(string $range): ?array
    {
        $range = trim($range);
        if ($range === '') {
            return null;
        }

        $parts = explode('/', $range, 2);
        $subnet = trim($parts[0]);
        $subnetBin = @inet_pton($subnet);
        if ($subnetBin === false) {
            return null;
        }

        $maxBits = strlen($subnetBin) * 8;
        if (count($parts) === 1) {
            return [$subnetBin, $maxBits];
        }

        $rawPrefix = trim($parts[1]);
        if ($rawPrefix === '' || !ctype_digit($rawPrefix)) {
            return null;
        }

        $prefixLength = (int) $rawPrefix;
        if ($prefixLength < 0 || $prefixLength > $maxBits) {
            return null;
        }

        return [$subnetBin, $prefixLength];
    }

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
}
