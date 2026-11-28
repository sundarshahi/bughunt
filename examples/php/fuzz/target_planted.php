<?php
/** @var PhpFuzzer\Config $config */

/** The planted bug: a length is trusted without being checked. */
function first_field(string $data): string
{
    if (strlen($data) >= 2 && $data[0] === '!') {
        return $data[2 + ord($data[1])];
    }
    return '';
}

$config->setTarget(function (string $input) {
    first_field($input);
});
$config->setMaxLen(4096);
