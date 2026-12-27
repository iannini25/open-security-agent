"""Direct unit tests for legacy identifier resolution.

``legacy_names`` maps historical public identifiers to the current
English names. Callers resolve with ``DOMAINS.get(name, name)`` and
``ARTICLES.get(name, name)``, so these tests pin the contract that
lookup relies on: legacy names resolve to a canonical name, canonical
and unknown names pass through unchanged, and no canonical name is
itself a legacy key (which would need a second hop to resolve).
"""

import unittest

from open_security_agent.legacy_names import ARTICLES, DOMAINS


def resolve_domain(name):
    return DOMAINS.get(name, name)


def resolve_article(name):
    return ARTICLES.get(name, name)


class LegacyDomainTests(unittest.TestCase):
    def test_legacy_domain_resolves_to_canonical(self):
        self.assertEqual(resolve_domain("cripto"), "cryptography")
        self.assertEqual(resolve_domain("redes"), "networking")
        self.assertEqual(resolve_domain("ia"), "ai")

    def test_every_legacy_domain_resolves(self):
        for legacy, canonical in DOMAINS.items():
            with self.subTest(legacy=legacy):
                self.assertEqual(resolve_domain(legacy), canonical)
                self.assertNotEqual(legacy, canonical)

    def test_canonical_domain_passes_through(self):
        for canonical in DOMAINS.values():
            with self.subTest(canonical=canonical):
                self.assertEqual(resolve_domain(canonical), canonical)

    def test_unknown_domain_passes_through(self):
        self.assertEqual(resolve_domain("iot"), "iot")
        self.assertEqual(resolve_domain("not-a-domain"), "not-a-domain")
        self.assertEqual(resolve_domain(""), "")


class LegacyArticleTests(unittest.TestCase):
    def test_legacy_article_resolves_to_canonical(self):
        self.assertEqual(
            resolve_article("cripto-aead-kdf"), "cryptography-aead-kdf"
        )
        self.assertEqual(
            resolve_article("redes-tls-quic"), "networking-tls-quic"
        )

    def test_every_legacy_article_resolves(self):
        for legacy, canonical in ARTICLES.items():
            with self.subTest(legacy=legacy):
                self.assertEqual(resolve_article(legacy), canonical)
                self.assertNotEqual(legacy, canonical)

    def test_canonical_article_passes_through(self):
        for canonical in ARTICLES.values():
            with self.subTest(canonical=canonical):
                self.assertEqual(resolve_article(canonical), canonical)

    def test_unknown_article_passes_through(self):
        self.assertEqual(resolve_article("no-such-article"), "no-such-article")
        self.assertEqual(resolve_article(""), "")


class LegacyMappingShapeTests(unittest.TestCase):
    def test_canonical_names_are_not_legacy_keys(self):
        # A canonical name that was also a legacy key would resolve
        # again on a second lookup, so one hop must be enough.
        self.assertFalse(set(DOMAINS.values()) & set(DOMAINS))
        self.assertFalse(set(ARTICLES.values()) & set(ARTICLES))

    def test_resolution_is_idempotent(self):
        for legacy in DOMAINS:
            self.assertEqual(
                resolve_domain(resolve_domain(legacy)), resolve_domain(legacy)
            )
        for legacy in ARTICLES:
            self.assertEqual(
                resolve_article(resolve_article(legacy)),
                resolve_article(legacy),
            )

    def test_mappings_are_not_empty(self):
        self.assertTrue(DOMAINS)
        self.assertTrue(ARTICLES)


if __name__ == "__main__":
    unittest.main()
