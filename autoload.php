<?php

declare(strict_types=1);

/*
 * Loads the classes of this library without Composer:
 *
 *     require '/path/to/web-bot-auth-php/autoload.php';
 *
 * With Composer you do not need this file; `vendor/autoload.php` does the same.
 */
spl_autoload_register(static function (string $class): void {
    $prefix = 'Enfiladeguide\\WebBotAuth\\';
    if (str_starts_with($class, $prefix)) {
        $file = __DIR__ . '/src/' . substr($class, strlen($prefix)) . '.php';
        if (is_file($file)) {
            require $file;
        }
    }
});
