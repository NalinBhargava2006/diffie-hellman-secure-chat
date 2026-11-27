"""Classic (finite-field) Diffie-Hellman, implemented from scratch.

This module is the "learn mode" of the chat app: it shows the actual math
behind Diffie-Hellman using nothing but Python integers and pow().

    Public:   prime p, generator g
    Alice:    secret a  ->  A = g^a mod p   (sent to Bob)
    Bob:      secret b  ->  B = g^b mod p   (sent to Alice)
    Shared:   s = B^a mod p = A^b mod p = g^(ab) mod p

An eavesdropper sees p, g, A and B, but recovering a or b from them is the
discrete logarithm problem, which is infeasible for a 2048-bit p.

The real chat (Phase 3) uses X25519 instead; this module exists so the math
is visible and testable.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field


@dataclass(frozen=True)
class DHGroup:
    """Public Diffie-Hellman parameters shared by everyone."""

    name: str
    p: int  # prime modulus
    g: int  # generator
    # For a safe prime p = 2q + 1 where g generates the subgroup of order q,
    # peers' public keys can be checked to lie in that subgroup.
    check_subgroup: bool = False

    @property
    def q(self) -> int:
        return (self.p - 1) // 2

    @property
    def bits(self) -> int:
        return self.p.bit_length()


# RFC 3526, group 14: 2048-bit MODP group. p is a safe prime and g = 2
# generates the prime-order subgroup of size q = (p - 1) / 2.
_RFC3526_2048_HEX = (
    "FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1"
    "29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD"
    "EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245"
    "E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED"
    "EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D"
    "C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F"
    "83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D"
    "670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B"
    "E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9"
    "DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510"
    "15728E5A 8AACAA68 FFFFFFFF FFFFFFFF"
)

RFC3526_2048 = DHGroup(
    name="RFC 3526 MODP-2048",
    p=int(_RFC3526_2048_HEX.replace(" ", ""), 16),
    g=2,
    check_subgroup=True,
)

# Textbook toy group (p = 23, g = 5). Small enough to follow by hand in the
# visualizer. NEVER secure - anyone can brute-force it instantly.
TOY_GROUP = DHGroup(name="Toy (p=23, g=5)", p=23, g=5, check_subgroup=False)


class InvalidPublicKey(ValueError):
    """Raised when a peer's public value is unsafe to use."""


def generate_private_key(group: DHGroup) -> int:
    """Pick a uniformly random secret exponent in [2, p - 2]."""
    return secrets.randbelow(group.p - 3) + 2


def compute_public_key(group: DHGroup, private_key: int) -> int:
    """A = g^a mod p."""
    if not 2 <= private_key <= group.p - 2:
        raise ValueError("private key out of range [2, p-2]")
    return pow(group.g, private_key, group.p)


def validate_public_key(group: DHGroup, public_key: int) -> None:
    """Reject public values that would leak or fix the shared secret.

    - 0, 1 and p-1 force the shared secret to a predictable value.
    - Values outside [2, p-2] are not valid group elements.
    - For safe-prime groups, a value outside the order-q subgroup lets an
      attacker learn bits of our private key (small-subgroup attack).
    """
    if not isinstance(public_key, int) or not 2 <= public_key <= group.p - 2:
        raise InvalidPublicKey("public key must be in range [2, p-2]")
    if group.check_subgroup and pow(public_key, group.q, group.p) != 1:
        raise InvalidPublicKey("public key is not in the prime-order subgroup")


def compute_shared_secret(group: DHGroup, private_key: int, peer_public: int) -> int:
    """s = peer_public^private mod p, after validating peer_public."""
    validate_public_key(group, peer_public)
    return pow(peer_public, private_key, group.p)


def secret_to_bytes(group: DHGroup, secret: int) -> bytes:
    """Fixed-length big-endian encoding of the shared secret."""
    return secret.to_bytes((group.bits + 7) // 8, "big")


def fingerprint(group: DHGroup, secret: int) -> str:
    """Short SHA-256 fingerprint so two users can compare secrets visually.

    (Phase 3 replaces this with a proper HKDF key derivation.)
    """
    digest = hashlib.sha256(secret_to_bytes(group, secret)).hexdigest()
    return " ".join(digest[i : i + 4] for i in range(0, 16, 4)).upper()


@dataclass
class DHParty:
    """One side of a Diffie-Hellman exchange (Alice or Bob)."""

    name: str
    group: DHGroup = RFC3526_2048
    private_key: int = field(default=0, repr=False)
    public_key: int = field(init=False)
    shared_secret: int | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.private_key:
            self.public_key = compute_public_key(self.group, self.private_key)
            return
        # Re-draw until our public key is one a peer would accept. This only
        # matters for the toy group, where a = (p-1)/2 gives A = p-1; in the
        # RFC 3526 group, g = 2 never produces p-1.
        while True:
            self.private_key = generate_private_key(self.group)
            self.public_key = compute_public_key(self.group, self.private_key)
            try:
                validate_public_key(self.group, self.public_key)
                return
            except InvalidPublicKey:
                continue

    def receive(self, peer_public: int) -> int:
        self.shared_secret = compute_shared_secret(
            self.group, self.private_key, peer_public
        )
        return self.shared_secret


def _short(n: int, width: int = 24) -> str:
    s = str(n)
    return s if len(s) <= width else f"{s[:10]}...{s[-10:]} ({n.bit_length()} bits)"


def demo(group: DHGroup) -> None:
    print(f"\n=== {group.name} ===")
    print(f"p = {_short(group.p)}\ng = {group.g}")
    alice, bob = DHParty("Alice", group), DHParty("Bob", group)
    for party in (alice, bob):
        print(f"{party.name}: secret = {_short(party.private_key)}")
        print(f"{party.name}: public = {_short(party.public_key)}  (sent openly)")
    s_alice = alice.receive(bob.public_key)
    s_bob = bob.receive(alice.public_key)
    print(f"Alice computes s = {_short(s_alice)}")
    print(f"Bob   computes s = {_short(s_bob)}")
    print(f"Match: {s_alice == s_bob}   fingerprint: {fingerprint(group, s_alice)}")


if __name__ == "__main__":
    demo(TOY_GROUP)
    demo(RFC3526_2048)
