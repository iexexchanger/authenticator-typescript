<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Profile\TotpProfile;

require dirname(__DIR__, 2) . '/php/vendor/autoload.php';

// The optional cross-language test uses fixed, public inputs. No application credential is read.
$shortKey = Authenticator::secrets()->fromBytes('12345678901234567890');
$longKey = Authenticator::secrets()->fromBytes('12345678901234567890123456789012');
$times = [0, 1, 29, 30, 31, 59, 60, 1234567890, 4294967296, 20000000000, 9007199254740993];
$values = [];

foreach ([6, 7, 8] as $width) {
    foreach (HmacAlgorithm::cases() as $algorithm) {
        foreach ([1, 30, 45, 4294967295] as $period) {
            $module = Authenticator::totp(new TotpProfile($algorithm, $width, $period));

            foreach ($times as $seconds) {
                $timed = $module->generate($longKey, $seconds);
                $values[] = [
                    $timed->code->reveal(),
                    (string) $timed->timeStep,
                    (string) $timed->validFrom,
                    (string) $timed->expiresAt,
                ];
            }
        }
    }

    foreach ([Authenticator::mixedCodes($width), Authenticator::letterCodes($width)] as $module) {
        foreach ($times as $seconds) {
            $values[] = $module->generate($longKey, $seconds)->code->reveal();
        }
    }

    $counterModule = Authenticator::hotp($width);

    foreach ([...$times, PHP_INT_MAX - 1, PHP_INT_MAX] as $counter) {
        $values[] = $counterModule->generate($shortKey, $counter)->reveal();
    }
}

// Compare canonical links using precisely the same synthetic input lines provided by the Node test.
while (($line = fgets(STDIN)) !== false) {
    $uri = rtrim($line, "\r\n");
    $values[] = Authenticator::enrollmentUris()->parse($uri)->uri->reveal();
}

echo json_encode($values, JSON_THROW_ON_ERROR);
