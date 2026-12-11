<?php

declare(strict_types=1);

use Lcobucci\JWT\Encoding\JoseEncoder;
use Lock\Client\Auth\AccessToken;
use Lock\Client\Auth\OidcException;
use Lock\Client\Auth\Tenant;
use Lock\Client\Auth\Testing\FakeProvider;
use Lock\Client\Auth\Tokens\AccessTokenValidator;
use Lock\Client\Realm;

beforeEach(function () {
    $this->provider = new FakeProvider;
    $this->validator = new AccessTokenValidator(keyResolver([$this->provider->jwks('kid')]), 'https://id.example.com', 'https://id.example.com');
});

it('accepts a signed access token and exposes its claims', function () {
    $token = $this->validator->validate($this->provider->accessToken([
        'sub' => 'user-42',
        'client_id' => 'spa',
        'scopes' => ['openid', 'orders:read', 'tenant:acme'],
        'roles' => ['admin'],
        'tenant' => ['id' => 'tnt-1', 'slug' => 'acme', 'name' => 'Acme Inc.'],
        'tenant_roles' => ['owner', 'billing'],
    ], 'kid'));

    expect($token)->toBeInstanceOf(AccessToken::class)
        ->and($token->subject)->toBe('user-42')
        ->and($token->clientId)->toBe('spa')
        ->and($token->scopes)->toBe(['openid', 'orders:read', 'tenant:acme'])
        ->and($token->audience)->toBe(['https://id.example.com'])
        ->and($token->roles)->toBe(['admin'])
        ->and($token->tenant)->toEqual(new Tenant('tnt-1', 'acme', 'Acme Inc.'))
        ->and($token->tenantRoles)->toBe(['owner', 'billing'])
        ->and($token->expiresAt)->toBeGreaterThan(time())
        ->and($token->claim('tenant_roles'))->toBe(['owner', 'billing'])
        ->and($token->hasScope('orders:read'))->toBeTrue()
        ->and($token->hasAnyScope('orders:write', 'orders:read'))->toBeTrue()
        ->and($token->hasAllScopes('orders:write', 'orders:read'))->toBeFalse()
        ->and($token->hasRole('admin'))->toBeTrue()
        ->and($token->hasTenantRole('owner'))->toBeTrue()
        ->and($token->hasTenantRole('admin'))->toBeFalse()
        ->and($token->isMachineToken())->toBeFalse();
});

it('reads a client credentials token as a machine token without tenant', function () {
    $token = $this->validator->validate($this->provider->accessToken(['sub' => 'worker', 'client_id' => 'worker', 'scope' => 'reports:read'], 'kid'));

    expect($token->isMachineToken())->toBeTrue()
        ->and($token->scopes)->toBe(['reports:read'])
        ->and($token->tenant)->toBeNull()
        ->and($token->tenantRoles)->toBe([]);
});

it('checks the audience the resource server was registered as', function () {
    $validator = new AccessTokenValidator(keyResolver([$this->provider->jwks('kid')]), 'https://id.example.com', 'https://api.example.com');

    expect($validator->validate($this->provider->accessToken(['aud' => ['https://api.example.com']], 'kid'))->audience)
        ->toBe(['https://api.example.com'])
        ->and(fn () => $validator->validate($this->provider->accessToken([], 'kid')))
        ->toThrow(OidcException::class, 'audience does not include [https://api.example.com]');
});

it('rejects access tokens that fail a security check', function (Closure $token, string $message) {
    expect(fn () => $this->validator->validate($token($this->provider)))
        ->toThrow(OidcException::class, $message);
})->with([
    'not a jwt' => [fn () => 'garbage', 'could not be parsed'],
    'id token' => [fn (FakeProvider $p) => $p->idToken(idTokenClaims(['aud' => 'https://id.example.com']), 'kid'), 'invalid typ header'],
    'wrong key' => [fn () => new FakeProvider()->accessToken([], 'kid'), 'signature is invalid'],
    'alg downgrade' => [function () {
        $encoder = new JoseEncoder;
        $unsigned = $encoder->base64UrlEncode(json_encode(['typ' => 'at+jwt', 'alg' => 'HS256', 'kid' => 'kid']))
            .'.'.$encoder->base64UrlEncode(json_encode(['iss' => 'https://id.example.com', 'aud' => 'https://id.example.com', 'sub' => 'x', 'client_id' => 'x', 'exp' => time() + 60]));

        return $unsigned.'.'.$encoder->base64UrlEncode(hash_hmac('sha256', $unsigned, 'attacker-secret', true));
    }, 'signature is invalid'],
    'wrong issuer' => [fn (FakeProvider $p) => $p->accessToken(['iss' => 'https://evil.example.com'], 'kid'), 'issuer does not match'],
    'wrong audience' => [fn (FakeProvider $p) => $p->accessToken(['aud' => 'https://other.example.com'], 'kid'), 'audience does not include'],
    'expired' => [fn (FakeProvider $p) => $p->accessToken(['exp' => time() - 3600], 'kid'), 'has expired'],
    'not yet valid' => [fn (FakeProvider $p) => $p->accessToken(['nbf' => time() + 3600], 'kid'), 'not yet valid'],
    'missing client_id' => [fn (FakeProvider $p) => $p->accessToken(['client_id' => ''], 'kid'), 'missing a client_id'],
]);

it('tolerates clock skew within the leeway', function () {
    $token = $this->validator->validate($this->provider->accessToken(['exp' => time() - 30], 'kid'));

    expect($token->subject)->toBe('user-1');
});

it('validates access tokens for the realm by default', function () {
    $provider = new FakeProvider;
    $realm = new Realm('https://id.example.com/', 'client-123', http: jsonClient([$provider->jwks('kid')]));

    expect($realm->accessTokens()->validate($provider->accessToken([], 'kid'))->subject)->toBe('user-1')
        ->and(fn () => $realm->accessTokens('https://api.example.com')->validate($provider->accessToken([], 'kid')))
        ->toThrow(OidcException::class, 'audience does not include');
});
