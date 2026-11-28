<?php
/** @var PhpFuzzer\Config $config */
$config->setTarget(function (string $input) {
    // A promise, not just "did not crash": decoding what was encoded gives the original back.
    if (hex2bin(bin2hex($input)) !== $input) {
        throw new Error('the round trip changed the bytes');
    }
});
$config->setMaxLen(4096);
