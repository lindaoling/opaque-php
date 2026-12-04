# Contributing

Install dependencies with `composer install`, then run the following checks before opening a pull request.

```bash
composer cs-fix
composer cs-check
composer lint
composer static-analysis
composer test
```

The project uses PER Coding Style 3.1 as its PHP coding standard. PHP-CS-Fixer applies the current `@PER-CS` rule set and the project conventions in `.php-cs-fixer.dist.php` to `src`, `tests`, `tools`, and `examples`. The selected PHP-CS-Fixer release currently exposes `@PER-CS` as `@PER-CS3x0`, so a code review must also cover PER-CS 3.1 requirements that the tool does not yet encode.

Changes to protocol or cryptographic code should include a regression test and cite the relevant RFC section.

The coding standard references are [PER Coding Style 3.1](https://www.php-fig.org/per/coding-style/), [PHP-CS-Fixer PER rules](https://cs.symfony.com/doc/ruleSets/PER-CS.html), [PHP-CS-Fixer configuration](https://cs.symfony.com/doc/config.html), and the [PER-CS 3.1 migration notes](https://www.php-fig.org/per/coding-style/meta/migration-3.1/).
