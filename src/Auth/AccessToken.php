<?php

declare(strict_types=1);

namespace Lock\Client\Auth;

use SensitiveParameter;

/**
 * A validated RFC 9068 access token issued by a Lock realm.
 */
final readonly class AccessToken
{
    /**
     * @param  string  $subject  The user id, or the client id for a token without a user (client credentials).
     * @param  list<string>  $scopes
     * @param  list<string>  $audience
     * @param  list<string>  $roles  The user's realm roles (`roles` claim).
     * @param  Tenant|null  $tenant  The active tenant (`tenant` claim), null outside tenancy.
     * @param  list<string>  $tenantRoles  The user's roles in the active tenant (`tenant_roles` claim).
     * @param  array<string, mixed>|null  $actor  The acting party of an exchanged token (`act` claim).
     * @param  array<string, mixed>  $claims  Every claim of the token.
     */
    public function __construct(
        #[SensitiveParameter] public string $token,
        public string $subject,
        public string $clientId,
        public array $scopes,
        public array $audience,
        public int $expiresAt,
        public ?int $issuedAt = null,
        public ?string $id = null,
        public array $roles = [],
        public ?Tenant $tenant = null,
        public array $tenantRoles = [],
        public ?array $actor = null,
        public array $claims = [],
    ) {}

    /**
     * @param  array<string, mixed>  $claims  Claims as the JWT carries them, timestamps as integers.
     */
    public static function fromClaims(#[SensitiveParameter] string $token, array $claims): self
    {
        $scopes = is_array($claims['scopes'] ?? null)
            ? $claims['scopes']
            : explode(' ', is_string($claims['scope'] ?? null) ? $claims['scope'] : '');

        return new self(
            token: $token,
            subject: (string) ($claims['sub'] ?? ''),
            clientId: (string) ($claims['client_id'] ?? ''),
            scopes: self::strings($scopes),
            audience: self::strings((array) ($claims['aud'] ?? [])),
            expiresAt: (int) ($claims['exp'] ?? 0),
            issuedAt: isset($claims['iat']) ? (int) $claims['iat'] : null,
            id: is_string($claims['jti'] ?? null) ? $claims['jti'] : null,
            roles: self::strings((array) ($claims['roles'] ?? [])),
            tenant: Tenant::fromClaim($claims['tenant'] ?? null),
            tenantRoles: self::strings((array) ($claims['tenant_roles'] ?? [])),
            actor: is_array($claims['act'] ?? null) ? $claims['act'] : null,
            claims: $claims,
        );
    }

    public function hasScope(string $scope): bool
    {
        return in_array($scope, $this->scopes, true);
    }

    public function hasAnyScope(string ...$scopes): bool
    {
        return array_intersect($scopes, $this->scopes) !== [];
    }

    public function hasAllScopes(string ...$scopes): bool
    {
        return array_diff($scopes, $this->scopes) === [];
    }

    public function hasRole(string $role): bool
    {
        return in_array($role, $this->roles, true);
    }

    public function hasTenantRole(string $role): bool
    {
        return in_array($role, $this->tenantRoles, true);
    }

    /**
     * True for a token that carries no user, such as a client credentials token.
     */
    public function isMachineToken(): bool
    {
        return $this->subject === $this->clientId;
    }

    public function claim(string $name, mixed $default = null): mixed
    {
        return $this->claims[$name] ?? $default;
    }

    public function expiresIn(): int
    {
        return max(0, $this->expiresAt - time());
    }

    /**
     * @param  array<mixed>  $values
     * @return list<string>
     */
    private static function strings(array $values): array
    {
        return array_values(array_filter($values, fn (mixed $value): bool => is_string($value) && $value !== ''));
    }
}
