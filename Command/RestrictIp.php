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

declare(strict_types=1);

namespace MSP\AdminRestriction\Command;

use InvalidArgumentException;
use Magento\Framework\App\Cache\Manager;
use Magento\Framework\App\Config\ConfigResource\ConfigInterface;
use Magento\Framework\App\ObjectManager;
use Magento\Framework\Model\ResourceModel\Db\AbstractDb;
use MSP\AdminRestriction\Api\RestrictInterface;
use MSP\AdminRestriction\Model\IpRangeParser;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Throwable;

class RestrictIp extends Command
{
    private ConfigInterface $config;
    private Manager $cacheManager;
    private IpRangeParser $ipRangeParser;
    private RestrictInterface $restrict;

    public function __construct(
        ConfigInterface $config,
        Manager $cacheManager,
        ?IpRangeParser $ipRangeParser = null,
        ?RestrictInterface $restrict = null
    ) {
        parent::__construct();
        $this->config = $config;
        $this->cacheManager = $cacheManager;
        $this->ipRangeParser = $ipRangeParser ?? ObjectManager::getInstance()->get(IpRangeParser::class);
        $this->restrict = $restrict ?? ObjectManager::getInstance()->get(RestrictInterface::class);
    }

    protected function configure(): void
    {
        $this->setName('msp:security:admin_restriction:ip');
        $this->setDescription('Replace IP Admin Restriction list and enable it, or disable restriction');

        $this->addArgument(
            'ip',
            InputArgument::REQUIRED,
            __('Authorized comma-separated IPv4/IPv6 or CIDR list, or "disable"')->render()
        );

        parent::configure();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $rawRanges = trim((string) $input->getArgument('ip'));

        if ($rawRanges === 'disable') {
            if (!$this->restrict->isEnabled()) {
                $output->writeln('<info>Admin IP restriction is already disabled</info>');
                return Command::SUCCESS;
            }

            try {
                $this->config->saveConfig(
                    RestrictInterface::XML_PATH_ENABLED,
                    '0',
                    'default',
                    0
                );
            } catch (Throwable $e) {
                $output->writeln(sprintf('<error>Failed to disable IP restriction: %s</error>', $e->getMessage()));
                return Command::FAILURE;
            }

            if (!$this->cleanConfigCache($output)) {
                return Command::FAILURE;
            }

            $output->writeln('<info>Admin IP restriction has been disabled</info>');

            return Command::SUCCESS;
        }

        try {
            $validatedRanges = $this->ipRangeParser->parseValidated($rawRanges);
        } catch (InvalidArgumentException $e) {
            $output->writeln(sprintf('<error>%s</error>', $e->getMessage()));
            return Command::FAILURE;
        }

        $normalized = implode(',', $validatedRanges);

        if ($this->restrict->isEnabled() && $this->restrict->getAllowedRanges() === $validatedRanges) {
            $output->writeln('<info>No changes have been made</info>');
            return Command::SUCCESS;
        }

        $inTransaction = false;

        try {
            if ($this->config instanceof AbstractDb) {
                $this->config->beginTransaction();
                $inTransaction = true;
            }

            $this->config->saveConfig(
                RestrictInterface::XML_PATH_AUTHORIZED_RANGES,
                $normalized,
                'default',
                0
            );

            $this->config->saveConfig(
                RestrictInterface::XML_PATH_ENABLED,
                '1',
                'default',
                0
            );

            if ($inTransaction) {
                $this->config->commit();
            }
        } catch (Throwable $e) {
            if ($inTransaction && $this->config instanceof AbstractDb) {
                $this->config->rollBack();
            }

            $output->writeln(sprintf('<error>Failed to save IP restriction settings: %s</error>', $e->getMessage()));
            return Command::FAILURE;
        }

        if (!$this->cleanConfigCache($output)) {
            return Command::FAILURE;
        }

        $output->writeln(sprintf('<info>Authorized IP list replaced and enabled: %s</info>', $normalized));

        return Command::SUCCESS;
    }

    private function cleanConfigCache(OutputInterface $output): bool
    {
        try {
            $this->cacheManager->clean(['config']);
        } catch (Throwable $e) {
            $output->writeln(sprintf(
                '<error>Configuration was saved, but cleaning the config cache failed: %s</error>',
                $e->getMessage()
            ));
            return false;
        }

        return true;
    }
}
