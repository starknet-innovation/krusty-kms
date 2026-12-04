# fn-dsa-sign 0.4.0, patched for Krusty

This directory is [`fn-dsa-sign` 0.4.0](https://crates.io/crates/fn-dsa-sign/0.4.0)
by Thomas Pornin, unpacked from crates.io (`.crate` SHA-256
`01a64adea5213c0f5d5f77d862b5d06b56a47dc317f19d7e3b164830c92f4693`, equal to the
registry index checksum; upstream commit
[`dc1832bc`](https://github.com/pornin/rust-fn-dsa/tree/dc1832bc755a2803c82b7d43a0a32af25dce5c42),
tag `v0.4.0`), plus the patch below. Licence: Unlicense; `LICENSE` is copied
from that commit because the crate package does not include it.

The workspace uses it through `[patch.crates-io]` in the root `Cargo.toml`.
Only `krusty-kms`'s `pq-falcon` feature depends on it. `fn-dsa-comm` and
`fn-dsa-kgen` 0.4.0 come from crates.io unmodified.

`pq-falcon` is a workspace feature: `[patch]` does not travel with a published
crate, so a crates.io build of `krusty-kms` with `pq-falcon` on does not
compile unless the consumer's own workspace root carries the same patch:

```toml
[patch.crates-io]
fn-dsa-sign = { path = "<copy of this directory>" }
```

Default builds, and docs.rs, do not enable it.

## Why

The Bramble post-quantum account verifies original (round-3) Falcon-512: the
hash-to-point is `SHAKE256(nonce || message)` read as big-endian 16-bit words.
Upstream 0.4.0 implements the FIPS 206 draft, which hashes a 64-byte `mu` and
reads little-endian words, and its signing core takes only `mu`.

## What the patch changes

- `SigningKey::sign_falcon(rng, message, sig)`: a new trait method that signs
  the raw message with the original Falcon hash-to-point. The 40-byte nonce
  and the sampler seed are separate draws from `rng` (upstream draws the
  nonce from the sampler's PRNG), and the seed is hedged with the hashed
  signing key, the nonce and the message, as `sign()` hedges with `mu`. The
  seed is held in a `Zeroizing` buffer.
  Output format and failure behaviour are those of `sign()`.
- `sign_inner()` and `sign_avx2_inner()` take a `Message` (`Mu`, the upstream
  behaviour, or `Raw`) instead of `mu`; `Message::point()` replaces the
  nonce draw and `hash_to_point()` call in both.
- The AVX2/scalar dispatch moves from `sign()` into `sign_with_seed()`,
  shared by both methods.
- The upstream KAT test passes `Message::Mu(&KAT_512_MU)`.

Not touched: the sampler, key decoding, the FFT and floating-point code, and
the signing arithmetic. Upstream's tests, including the Falcon-512 KAT through
`sign()`, pass unchanged in result.

## Files

`tests/vendored_fn_dsa_sign.rs` in `krusty-kms` checks every hash in this
table, that no other file is present, and that reversing the patch below
turns each patched file back into the upstream hash in the table (so the
diff, the table and the files must agree). Columns: SHA-256 now, SHA-256 in
the crates.io package (`added` if not there), path. `tools/verify-vendored-fn-dsa-sign.sh`
(run by the Guardrails workflow) downloads the crates.io package, checks its
SHA-256 against the pinned value and the registry index, and checks the
upstream column against its files.

```sha256
534259ce89e9f28bfa3e7bd22db921d7d394638aefd464ecba030d4446a46c0d 534259ce89e9f28bfa3e7bd22db921d7d394638aefd464ecba030d4446a46c0d .cargo_vcs_info.json
2fccf0de0d34f6f4c13294d2022caa4f04cfe316464d6f0193fd7c1d46314589 2fccf0de0d34f6f4c13294d2022caa4f04cfe316464d6f0193fd7c1d46314589 Cargo.lock
d1a2805b7b9132f8ef2e00022fe8d5548bb99748a8c0bc42fa158a13853efd84 d1a2805b7b9132f8ef2e00022fe8d5548bb99748a8c0bc42fa158a13853efd84 Cargo.toml
cc4388a0503a994c8ebe992c224686399733ac4b9c6c1b4a84ee52b10853545f cc4388a0503a994c8ebe992c224686399733ac4b9c6c1b4a84ee52b10853545f Cargo.toml.orig
6b0382b16279f26ff69014300541967a356a666eb0b91b422f6862f6b7dad17e added LICENSE
9fb5459a57a6a962960a9bd6b1634aa44201bee37bff21adcb61535be640cf1a 9fb5459a57a6a962960a9bd6b1634aa44201bee37bff21adcb61535be640cf1a README.md
febd0fa75318003553d745a35687c58704c24a9c7a622ed04218a5fc9f6a0e4f febd0fa75318003553d745a35687c58704c24a9c7a622ed04218a5fc9f6a0e4f src/flr.rs
61d17af97cacf6d52d492ed9bfd28bea5356252940c9c87a9e4b0f5551aea902 61d17af97cacf6d52d492ed9bfd28bea5356252940c9c87a9e4b0f5551aea902 src/flr_emu.rs
a97340dbcd2a863c08e83cd7341129e23c566353f527c92eec6ff20d0b2ce564 a97340dbcd2a863c08e83cd7341129e23c566353f527c92eec6ff20d0b2ce564 src/flr_native.rs
6c4c6a3a85399cffacdc626e9ab33197e0655f1c257c8dd8ed4b889a74b2dd02 b740e5f32db97e4bb7ea9342e901835a847cfc0567f9ac8cf15d93fd298ce5a4 src/lib.rs
14d54785fd58cd272f2b27761fcfc9ff635e4b2ca34807dbac1da20a1a1fde28 14d54785fd58cd272f2b27761fcfc9ff635e4b2ca34807dbac1da20a1a1fde28 src/poly.rs
7fd008100945fb09c3bbf91224a5c7a99e7f4302bbd58eb8b41f547b4de371b4 7fd008100945fb09c3bbf91224a5c7a99e7f4302bbd58eb8b41f547b4de371b4 src/poly_avx2.rs
55a50b6f451da20c0144159c3c101fd80fd64377e08f19ef18fe8c2fd5c8a04f 55a50b6f451da20c0144159c3c101fd80fd64377e08f19ef18fe8c2fd5c8a04f src/sampler.rs
021e40a628154b8eaeb744c2c325c414ec6a69807781cdb046b7b7e8e7074f0e 021e40a628154b8eaeb744c2c325c414ec6a69807781cdb046b7b7e8e7074f0e src/sampler_avx2.rs
6a378a493add257ba41285ad0f44c1c70a5c7e183bbc214677b7a0d440cae40b 0d40f097853e03eaca682fe28ae2d77a7e276f08bbcc926d0601eb443acc6e99 src/sign_avx2.rs
```

## Patch

Against the crates.io 0.4.0 sources (`diff -ruN`, timestamps removed; the
added `LICENSE` is not shown):

```diff
diff -ruN a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -144,6 +144,51 @@
     fn sign<T: CryptoRng + RngCore>(&mut self, rng: &mut T,
         ctx: &DomainContext, id: &HashIdentifier, hv: &[u8], sig: &mut [u8])
         -> Option<()>;
+
+    /// Krusty patch: generate an original (round-3) Falcon signature of
+    /// the raw `message`, hashed to a point as `SHAKE256(nonce || message)`
+    /// read as big-endian 16-bit words. The 40-byte nonce and the sampler
+    /// seed are separate draws from `rng`. Same output format and failure
+    /// behaviour as `sign()`.
+    fn sign_falcon<T: CryptoRng + RngCore>(&mut self, rng: &mut T,
+        message: &[u8], sig: &mut [u8]) -> Option<()>;
+}
+
+/// Krusty patch: what signing hashes to a point.
+#[derive(Clone, Copy)]
+enum Message<'a> {
+    /// FN-DSA `mu` (64 bytes); the nonce comes from the sampler (upstream).
+    Mu(&'a [u8]),
+    /// Original Falcon: a caller-supplied nonce and the raw message.
+    Raw { nonce: &'a [u8; 40], message: &'a [u8] },
+}
+
+impl Message<'_> {
+    /// Hash `nonce` and the message representative into `hm`.
+    fn hash_to_point(self, nonce: &[u8], hm: &mut [u16]) {
+        match self {
+            Message::Mu(mu) => hash_to_point(nonce, mu, hm),
+            Message::Raw { message, .. } => {
+                let mut sh = SHAKE256::new();
+                sh.inject(nonce);
+                sh.inject(message);
+                sh.flip();
+                let mut i = 0;
+                while i < hm.len() {
+                    let mut v = [0u8; 2];
+                    sh.extract(&mut v);
+                    let mut w = ((v[0] as u16) << 8) | (v[1] as u16);
+                    if w < 61445 {
+                        while w >= 12289 {
+                            w -= 12289;
+                        }
+                        hm[i] = w;
+                        i += 1;
+                    }
+                }
+            }
+        }
+    }
 }
 
 macro_rules! sign_key_impl {
@@ -269,8 +314,6 @@
             ctx: &DomainContext, id: &HashIdentifier, hv: &[u8], sig: &mut [u8])
             -> Option<()>
         {
-            let n = 1usize << self.logn;
-
             // Get the message representative.
             let mu = if id.0.len() == 1 && id.0[0] == 0xFE {
                 // External mu mode. The mu value is in hv.
@@ -294,14 +337,48 @@
             sh.flip();
             sh.extract(&mut seed);
 
+            self.sign_with_seed(&seed, Message::Mu(&mu), sig)
+        }
+
+        fn sign_falcon<T: CryptoRng + RngCore>(&mut self, rng: &mut T,
+            message: &[u8], sig: &mut [u8]) -> Option<()>
+        {
+            // The nonce is public, so the sampler seed is a separate draw.
+            let mut nonce = [0u8; 40];
+            rng.fill_bytes(&mut nonce);
+            let mut seed = zeroize::Zeroizing::new([0u8; 40]);
+            rng.fill_bytes(&mut seed[..]);
+
+            // Hedging, as in sign(), over the nonce and the message.
+            let mut sh = SHAKE256::new();
+            sh.inject(&self.hashed_sign_key);
+            sh.inject(&nonce);
+            sh.inject(message);
+            sh.inject(&seed[..]);
+            sh.flip();
+            sh.extract(&mut seed[..]);
+
+            self.sign_with_seed(&seed[..],
+                Message::Raw { nonce: &nonce, message }, sig)
+        }
+    }
+
+    impl $typename {
+        // Krusty patch: the signing dispatch, shared by sign() and
+        // sign_falcon(); unchanged from upstream sign() apart from `msg`.
+        fn sign_with_seed(&mut self, seed: &[u8], msg: Message, sig: &mut [u8])
+            -> Option<()>
+        {
+            let n = 1usize << self.logn;
+
             #[cfg(all(not(feature = "no_avx2"), target_arch = "x86_64"))]
             if self.use_avx2 {
                 let rr;
                 unsafe {
                     rr = sign_avx2::sign_avx2_inner::<SHAKE256_PRNG>(
-                        self.logn, &seed,
+                        self.logn, seed,
                         &self.f[..n], &self.g[..n], &self.F[..n], &self.G[..n],
-                        &mu, sig,
+                        msg, sig,
                         #[cfg(not(feature = "small_context"))]
                         &self.basis[..(4 * n)],
                         &mut self.tmp_i16, &mut self.tmp_u16,
@@ -310,9 +387,9 @@
                 return if rr { Some(()) } else { None };
             }
 
-            let rr = sign_inner::<SHAKE256_PRNG>(self.logn, &seed,
+            let rr = sign_inner::<SHAKE256_PRNG>(self.logn, seed,
                 &self.f[..n], &self.g[..n], &self.F[..n], &self.G[..n],
-                &mu, sig,
+                msg, sig,
                 #[cfg(not(feature = "small_context"))]
                 &self.basis[..(4 * n)],
                 &mut self.tmp_i16, &mut self.tmp_u16, &mut self.tmp_flr);
@@ -481,7 +558,7 @@
 
 fn sign_inner<P: PRNG>(logn: u32, seed: &[u8],
     f: &[i8], g: &[i8], F: &[i8], G: &[i8],
-    mu: &[u8], sig: &mut [u8],
+    msg: Message, sig: &mut [u8],
     #[cfg(not(feature = "small_context"))]
     basis: &[flr::FLR],
     tmp_i16: &mut [i16], tmp_u16: &mut [u16], tmp_flr: &mut [flr::FLR])
@@ -493,7 +570,6 @@
     assert!(g.len() == n);
     assert!(F.len() == n);
     assert!(G.len() == n);
-    assert!(mu.len() == 64);
     assert!(sig.len() == signature_size(logn));
 
     // The signing process fails with probability about 1/2450 at n=512,
@@ -507,13 +583,20 @@
         seed2[40] = counter;
         let mut samp = sampler::Sampler::<P>::new(logn, &seed2);
 
-        // Get a 40-byte nonce.
-        let mut nonce = [0u8; 40];
-        samp.next_bytes(&mut nonce);
+        // Krusty patch: in Raw mode the nonce is the caller's, not drawn.
+        let nonce = match msg {
+            Message::Mu(_) => {
+                // Get a 40-byte nonce.
+                let mut nonce = [0u8; 40];
+                samp.next_bytes(&mut nonce);
+                nonce
+            }
+            Message::Raw { nonce, .. } => *nonce,
+        };
 
         // Hash the nonce and message representative into a polynomial.
         let hm = &mut tmp_u16[0..n];
-        hash_to_point(&nonce, mu, hm);
+        msg.hash_to_point(&nonce, hm);
 
         // Lattice basis is B = [[g, -f], [G, -F]]. We need it in FFT
         // format, then we compute the Gram matrix G = B*adj(B).
@@ -797,7 +880,7 @@
         // used when calling sk.sign() later on.
         assert!(sign_inner::<SHAKE256_PRNG>(9, &KAT_512_SIGN_SEED_DERIVED,
             &sk.f[..512], &sk.g[..512], &sk.F[..512], &sk.G[..512],
-            &KAT_512_MU, &mut sig,
+            Message::Mu(&KAT_512_MU), &mut sig,
             #[cfg(not(feature = "small_context"))]
             &sk.basis[..(4 << 9)],
             &mut sk.tmp_i16, &mut sk.tmp_u16, &mut sk.tmp_flr));
diff -ruN a/src/sign_avx2.rs b/src/sign_avx2.rs
--- a/src/sign_avx2.rs
+++ b/src/sign_avx2.rs
@@ -158,7 +158,7 @@
 pub(crate) unsafe fn sign_avx2_inner<P: PRNG>(
     logn: u32, seed: &[u8],
     f: &[i8], g: &[i8], F: &[i8], G: &[i8],
-    mu: &[u8], sig: &mut [u8],
+    msg: Message, sig: &mut [u8],
     #[cfg(not(feature = "small_context"))]
     basis: &[flr::FLR],
     tmp_i16: &mut [i16], tmp_u16: &mut [u16], tmp_flr: &mut [flr::FLR])
@@ -170,7 +170,6 @@
     assert!(g.len() == n);
     assert!(F.len() == n);
     assert!(G.len() == n);
-    assert!(mu.len() == 64);
     assert!(sig.len() == signature_size(logn));
 
     // The signing process fails with probability about 1/2450 at n=512,
@@ -184,13 +183,20 @@
         seed2[40] = counter;
         let mut samp = sampler_avx2::Sampler::<P>::new(logn, &seed2);
 
-        // Get a 40-byte nonce.
-        let mut nonce = [0u8; 40];
-        samp.next_bytes(&mut nonce);
+        // Krusty patch: in Raw mode the nonce is the caller's, not drawn.
+        let nonce = match msg {
+            Message::Mu(_) => {
+                // Get a 40-byte nonce.
+                let mut nonce = [0u8; 40];
+                samp.next_bytes(&mut nonce);
+                nonce
+            }
+            Message::Raw { nonce, .. } => *nonce,
+        };
 
         // Hash the nonce and message representative into a polynomial.
         let hm = &mut tmp_u16[0..n];
-        hash_to_point(&nonce, mu, hm);
+        msg.hash_to_point(&nonce, hm);
 
         // Lattice basis is B = [[g, -f], [G, -F]]. We need it in FFT
         // format, then we compute the Gram matrix G = B*adj(B).
```
