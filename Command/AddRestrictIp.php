<?php

declare(strict_types=1);

namespace MSP\AdminRestriction\Command;

use InvalidArgumentException;
use Magento\Framework\App\Cache\Manager;
use Magento\Framework\App\Config\ConfigResource\ConfigInterface;
use Magento\Framework\App\ObjectManager;
use MSP\AdminRestriction\Api\RestrictInterface;
use MSP\AdminRestriction\Model\IpRangeParser;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Throwable;

class AddRestrictIp extends Command
{
    private const ARG_IP = 'ip';

    private Manager $cacheManager;
    private IpRangeParser $ipRangeParser;

    public function __construct(
        private readonly ConfigInterface $scopeConfig,
        private readonly RestrictInterface $restrict,
        ?Manager $cacheManager = null,
        ?IpRangeParser $ipRangeParser = null,
    ) {
        parent::__construct();
        $this->cacheManager = $cacheManager ?? ObjectManager::getInstance()->get(Manager::class);
        $this->ipRangeParser = $ipRangeParser ?? ObjectManager::getInstance()->get(IpRangeParser::class);
    }

    protected function configure(): void
    {
        $this->setName('msp:security:admin_restriction:add_ip')
            ->setDescription('Append IP addresses or CIDR ranges to Admin Restriction')
            ->addArgument(
                self::ARG_IP,
                InputArgument::REQUIRED,
                __('Authorized comma-separated IPv4/IPv6 or CIDR list')->render()
            );
    }

    public function execute(InputInterface $input, OutputInterface $output): int
    {
        $rawInput = (string) $input->getArgument(self::ARG_IP);

        try {
            $parsedInputs = $this->ipRangeParser->parseValidated($rawInput);
        } catch (InvalidArgumentException $e) {
            $output->writeln(sprintf('<error>%s</error>', $e->getMessage()));
            return Command::FAILURE;
        }

        $allowedList = $this->restrict->getAllowedRanges();
        $changes = [];

        foreach ($parsedInputs as $ip) {
            if (in_array($ip, $allowedList, true)) {
                $output->writeln(sprintf('<info>IP %s already exists</info>', $ip));
                continue;
            }

            $changes[] = $ip;
        }

        if ($changes === []) {
            $output->writeln('<info>No changes have been made</info>');
            return Command::SUCCESS;
        }

        try {
            $this->scopeConfig->saveConfig(
                RestrictInterface::XML_PATH_AUTHORIZED_RANGES,
                implode(',', array_merge($allowedList, $changes)),
                'default',
                0
            );
        } catch (Throwable $e) {
            $output->writeln(sprintf('<error>Failed to save authorized IP list: %s</error>', $e->getMessage()));
            return Command::FAILURE;
        }

        try {
            $this->cacheManager->clean(['config']);
        } catch (Throwable $e) {
            $output->writeln(sprintf(
                '<error>Authorized IP list was saved, but cleaning the config cache failed: %s</error>',
                $e->getMessage()
            ));
            return Command::FAILURE;
        }

        $output->writeln(sprintf(
            '<info>IPs %s have been added to the list</info>',
            implode(', ', $changes)
        ));

        return Command::SUCCESS;
    }
}
