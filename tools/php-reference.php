<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Profile\HmacAlgorithm;
use IEXExchanger\Authenticator\Profile\HotpProfile;
use IEXExchanger\Authenticator\Profile\LetterCodeProfile;
use IEXExchanger\Authenticator\Profile\MixedCodeProfile;
use IEXExchanger\Authenticator\Profile\TotpProfile;
use IEXExchanger\Authenticator\Secret\SharedSecret;

require dirname(__DIR__, 2) . '/php/vendor/autoload.php';

/**
 * Run the optional sibling-package comparison using the same public API as a host.
 *
 * The Node driver supplies only local fixture rows. The public keys are built
 * independently in each process and positions cross the JSON boundary as strings.
 * Any failed self-verification terminates the run before printing a partial result.
 *
 * @param Authenticator $auth Client reused across all six registration formats.
 * @param SharedSecret $shortKey RFC 4226 counter credential.
 * @param SharedSecret $longKey RFC 6238 SHA-256 example shared by the timed and action fixtures.
 * @param stdClass $input One locally generated request from compare-php.mjs.
 *
 * @return bool|string|list<string|null> Exact comparison value for the corresponding Node request.
 *
 * @throws RuntimeException If the SDK rejects a generated code or the matrix contains an unknown kind.
 */
function evaluateFixture(
    Authenticator $auth,
    #[SensitiveParameter] SharedSecret $shortKey,
    #[SensitiveParameter] SharedSecret $longKey,
    #[SensitiveParameter] stdClass $input,
): bool|string|array {
    if ($input->kind === 'domain') {
        try {
            return $auth->enrollment->parse($input->link)->searchDomain
                ?? throw new RuntimeException('The test registration lost its search hint.');
        } catch (InvalidEnrollmentException) {
            return false;
        }
    }

    if ($input->kind === 'import') {
        return $auth->enrollment->parse($input->link)->uri->reveal();
    }

    if ($input->kind === 'scan') {
        return $auth->scan->verify(
            secret: $longKey,
            originalPayload: $input->payload,
            expectedServiceId: 'demo',
            response: $input->response,
            unixSeconds: (int) $input->seconds,
        );
    }

    if ($input->kind === 'hotp') {
        $module = $auth->forProfile(new HotpProfile($input->digits));
        $counter = (int) $input->counter;
        $code = $module->generate($shortKey, $counter)->reveal();

        if ($counter === PHP_INT_MAX) {
            return [$code, null];
        }

        $match = $module->verify($shortKey, $code, $counter)
            ?? throw new RuntimeException('Generated HOTP did not verify.');

        return [$code, (string) $match->nextCounter];
    }

    $profile = match ($input->kind) {
        'totp' => new TotpProfile(
            algorithm: HmacAlgorithm::from(strtolower($input->algorithm)),
            digits: $input->digits,
            periodSeconds: $input->periodSeconds,
        ),
        'mixed-v1' => new MixedCodeProfile($input->length),
        'letters-v1' => new LetterCodeProfile($input->length),
        default => throw new RuntimeException('Unknown comparison kind.'),
    };

    $module = $auth->forProfile($profile);
    $seconds = (int) $input->seconds;
    $timed = $module->generate($longKey, $seconds);
    $code = $timed->code->reveal();
    $match = $module->verify($longKey, $code, $seconds)
        ?? throw new RuntimeException('Generated timed code did not verify.');

    return [
        $code,
        (string) $timed->timeStep,
        (string) $timed->validFrom,
        (string) $timed->expiresAt,
        (string) $match->matchedStep,
    ];
}

$auth = new Authenticator();
$shortKey = $auth->secrets->fromBytes('12345678901234567890');
$longKey = $auth->secrets->fromBytes('12345678901234567890123456789012');
$inputs = json_decode(stream_get_contents(STDIN), flags: JSON_THROW_ON_ERROR);
$values = [];

foreach ($inputs as $input) {
    $values[] = evaluateFixture($auth, $shortKey, $longKey, $input);
}

/*
 * Discover the actual client surface, including inherited verification
 * and provisioning methods. The TypeScript driver compares sorted names
 * before inspecting any calculation so a missing resource cannot pass unnoticed.
 */
$resources = [];

foreach (get_object_vars($auth) as $name => $resource) {
    $methods = new ReflectionObject($resource);
    $names = [];

    foreach ($methods->getMethods(ReflectionMethod::IS_PUBLIC) as $method) {
        if (!$method->isConstructor()) {
            $names[] = $method->getName();
        }
    }

    sort($names, SORT_STRING);
    $resources[$name] = $names;
}

echo json_encode(['resources' => $resources, 'values' => $values], JSON_THROW_ON_ERROR);
