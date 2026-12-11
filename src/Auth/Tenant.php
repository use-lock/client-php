<?php

declare(strict_types=1);

namespace Lock\Client\Auth;

/**
 * The tenant an access token is bound to, from Lock's `tenant` claim.
 */
final readonly class Tenant
{
    public function __construct(
        public string $id,
        public string $slug,
        public string $name,
    ) {}

    /**
     * Null unless the claim carries a string id and slug.
     */
    public static function fromClaim(mixed $claim): ?self
    {
        if (! is_array($claim) || ! is_string($claim['id'] ?? null) || ! is_string($claim['slug'] ?? null)) {
            return null;
        }

        return new self($claim['id'], $claim['slug'], is_string($claim['name'] ?? null) ? $claim['name'] : $claim['slug']);
    }
}
