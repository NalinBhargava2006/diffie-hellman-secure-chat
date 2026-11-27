"""Tests for the from-scratch Diffie-Hellman module.

Run from the project root:  python -m unittest -v
"""

import random
import unittest

from client.dh_classic import (
    RFC3526_2048,
    TOY_GROUP,
    DHParty,
    InvalidPublicKey,
    compute_public_key,
    compute_shared_secret,
    fingerprint,
    generate_private_key,
    secret_to_bytes,
    validate_public_key,
)


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin primality test."""
    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
        if n % small == 0:
            return n == small
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    rng = random.Random(1234)
    for _ in range(rounds):
        x = pow(rng.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


class TestGroupParameters(unittest.TestCase):
    def test_rfc3526_is_2048_bit_safe_prime(self):
        p = RFC3526_2048.p
        self.assertEqual(p.bit_length(), 2048)
        self.assertTrue(is_probable_prime(p), "p must be prime")
        self.assertTrue(is_probable_prime((p - 1) // 2), "q = (p-1)/2 must be prime")

    def test_rfc3526_generator_has_order_q(self):
        g, p, q = RFC3526_2048.g, RFC3526_2048.p, RFC3526_2048.q
        self.assertEqual(pow(g, q, p), 1)
        self.assertNotEqual(pow(g, 2, p), 1)

    def test_toy_group_is_prime(self):
        self.assertTrue(is_probable_prime(TOY_GROUP.p))


class TestKeyExchange(unittest.TestCase):
    def test_textbook_example(self):
        # Classic worked example: p=23, g=5, a=4, b=3
        A = compute_public_key(TOY_GROUP, 4)
        B = compute_public_key(TOY_GROUP, 3)
        self.assertEqual((A, B), (4, 10))
        self.assertEqual(compute_shared_secret(TOY_GROUP, 4, B), 18)
        self.assertEqual(compute_shared_secret(TOY_GROUP, 3, A), 18)

    def test_both_parties_agree_toy(self):
        for _ in range(200):
            alice, bob = DHParty("Alice", TOY_GROUP), DHParty("Bob", TOY_GROUP)
            self.assertEqual(alice.receive(bob.public_key), bob.receive(alice.public_key))

    def test_both_parties_agree_2048(self):
        for _ in range(5):
            alice, bob = DHParty("Alice"), DHParty("Bob")
            self.assertEqual(alice.receive(bob.public_key), bob.receive(alice.public_key))

    def test_different_sessions_give_different_secrets(self):
        s1 = DHParty("A").receive(DHParty("B").public_key)
        s2 = DHParty("A").receive(DHParty("B").public_key)
        self.assertNotEqual(s1, s2)

    def test_eavesdropper_cannot_combine_public_keys(self):
        # Multiplying the public values does NOT give the secret (g^(a+b) != g^(ab)).
        alice, bob = DHParty("Alice"), DHParty("Bob")
        shared = alice.receive(bob.public_key)
        naive_guess = (alice.public_key * bob.public_key) % RFC3526_2048.p
        self.assertNotEqual(shared, naive_guess)


class TestValidation(unittest.TestCase):
    def test_rejects_degenerate_public_keys(self):
        p = RFC3526_2048.p
        for bad in (0, 1, p - 1, p, p + 1, -5):
            with self.subTest(bad=bad), self.assertRaises(InvalidPublicKey):
                validate_public_key(RFC3526_2048, bad)

    def test_rejects_key_outside_subgroup(self):
        # Find a value that is NOT in the order-q subgroup (a quadratic non-residue).
        p, q = RFC3526_2048.p, RFC3526_2048.q
        bad = next(x for x in range(3, 1000) if pow(x, q, p) != 1)
        with self.assertRaises(InvalidPublicKey):
            validate_public_key(RFC3526_2048, bad)

    def test_rejects_private_key_out_of_range(self):
        for bad in (0, 1, TOY_GROUP.p - 1):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                compute_public_key(TOY_GROUP, bad)

    def test_generated_private_keys_in_range(self):
        for _ in range(500):
            k = generate_private_key(TOY_GROUP)
            self.assertTrue(2 <= k <= TOY_GROUP.p - 2)


class TestEncoding(unittest.TestCase):
    def test_secret_bytes_fixed_length(self):
        self.assertEqual(len(secret_to_bytes(RFC3526_2048, 5)), 256)

    def test_fingerprint_matches_for_both_sides(self):
        alice, bob = DHParty("Alice"), DHParty("Bob")
        f1 = fingerprint(RFC3526_2048, alice.receive(bob.public_key))
        f2 = fingerprint(RFC3526_2048, bob.receive(alice.public_key))
        self.assertEqual(f1, f2)
        self.assertRegex(f1, r"^[0-9A-F]{4}( [0-9A-F]{4}){3}$")


if __name__ == "__main__":
    unittest.main()
