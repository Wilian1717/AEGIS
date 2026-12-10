<?php

/**
 * Aegis: access-control tests for Laravel (Pest).
 *
 * Copy into tests/Feature/, then rename the models, routes, fields, and roles to
 * match your app. Each test tries something an attacker would try. Keep one block
 * per protected resource, and add a test every time you fix a security bug.
 */

use App\Models\MenuItem;
use App\Models\Order;
use App\Models\User;

it('blocks guests from reading an order', function () {
    $order = Order::factory()->create();

    $this->getJson("/api/orders/{$order->id}")->assertUnauthorized();
});

it('hides other users\' orders', function () {
    $owner = User::factory()->create();
    $intruder = User::factory()->create();
    $order = Order::factory()->for($owner)->create();

    // 404 (or 403) is fine. 200 means anyone can read anyone's order by changing the ID.
    $this->actingAs($intruder)
        ->getJson("/api/orders/{$order->id}")
        ->assertNotFound();
});

it('stops a user without permission from refunding', function () {
    $cashier = User::factory()->create(); // give this user a role without the refund permission
    $order = Order::factory()->create();

    $this->actingAs($cashier)
        ->postJson("/api/orders/{$order->id}/refund", ['amount' => 10000])
        ->assertForbidden();
});

it('ignores protected fields sent in a request (mass assignment)', function () {
    $user = User::factory()->create(['role' => 'cashier']);

    $this->actingAs($user)
        ->patchJson('/api/profile', ['name' => 'New name', 'role' => 'owner'])
        ->assertSuccessful();

    expect($user->fresh()->role)->toBe('cashier');
});

it('recomputes order totals on the server', function () {
    $user = User::factory()->create();
    $item = MenuItem::factory()->create(['price' => 25000]);

    $this->actingAs($user)
        ->postJson('/api/orders', [
            'items' => [['menu_item_id' => $item->id, 'qty' => 2]],
            'total' => 1, // a tampered total sent by the client
        ])
        ->assertCreated()
        ->assertJsonPath('data.total', 50000);
});

it('rejects negative quantities', function () {
    $user = User::factory()->create();
    $item = MenuItem::factory()->create(['price' => 25000]);

    $this->actingAs($user)
        ->postJson('/api/orders', ['items' => [['menu_item_id' => $item->id, 'qty' => -3]]])
        ->assertUnprocessable();
});

it('rate limits login attempts', function () {
    foreach (range(1, 5) as $attempt) {
        $this->postJson('/login', ['email' => 'owner@example.com', 'password' => 'wrong-password']);
    }

    // Fortify's throttle:login returns 429. Breeze returns 422 with a "Too many login attempts" message instead.
    $this->postJson('/login', ['email' => 'owner@example.com', 'password' => 'wrong-password'])
        ->assertStatus(429);
});
