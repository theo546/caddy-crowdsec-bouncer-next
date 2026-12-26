(function () {
  "use strict";
  var form = document.getElementById("captcha"), input = form.elements.challenge;
  var challenge = input.value, bits = +input.dataset.bits;

  // search returns the first nonce from start, by step, such that the SHA-256
  // of the challenge followed by the nonce in decimal starts with bits zero
  // bits. The challenge is exactly one block, compressed once.
  function search(challenge, bits, start, step) {
    var K = new Int32Array([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);
    var w = new Int32Array(64), mid = new Int32Array(8), h = new Int32Array(8), i, n, s;

    function compress(st, out) {
      var j, x, y, t1, t2;
      for (j = 16; j < 64; j++) {
        x = w[j - 15];
        y = w[j - 2];
        w[j] = ((x >>> 7 | x << 25) ^ (x >>> 18 | x << 14) ^ x >>> 3) + w[j - 16] +
          ((y >>> 17 | y << 15) ^ (y >>> 19 | y << 13) ^ y >>> 10) + w[j - 7] | 0;
      }
      var a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], k = st[7];
      for (j = 0; j < 64; j++) {
        t1 = k + ((e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7)) + (e & f ^ ~e & g) + K[j] + w[j] | 0;
        t2 = ((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10)) + (a & b ^ a & c ^ b & c) | 0;
        k = g; g = f; f = e; e = d + t1 | 0; d = c; c = b; b = a; a = t1 + t2 | 0;
      }
      out[0] = st[0] + a | 0; out[1] = st[1] + b | 0; out[2] = st[2] + c | 0; out[3] = st[3] + d | 0;
      out[4] = st[4] + e | 0; out[5] = st[5] + f | 0; out[6] = st[6] + g | 0; out[7] = st[7] + k | 0;
    }

    for (i = 0; i < 16; i++) {
      w[i] = challenge.charCodeAt(4 * i) << 24 | challenge.charCodeAt(4 * i + 1) << 16 |
        challenge.charCodeAt(4 * i + 2) << 8 | challenge.charCodeAt(4 * i + 3);
    }
    compress(new Int32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]), mid);
    for (n = start; ; n += step) {
      s = String(n);
      w.fill(0, 0, 16);
      for (i = 0; i < s.length; i++) {
        w[i >> 2] |= s.charCodeAt(i) << 24 - 8 * (i & 3);
      }
      w[i >> 2] |= 0x80 << 24 - 8 * (i & 3);
      w[15] = (64 + s.length) * 8;
      compress(mid, h);
      if (h[0] >>> 32 - bits === 0) {
        return s;
      }
    }
  }

  var workers = [], over = false;
  function done(nonce) {
    if (over) return;
    over = true;
    workers.forEach(function (w) { w.terminate(); });
    form.elements.nonce.value = nonce;
    solved();
  }
  // without workers, the search blocks the page, but still completes
  function fallback() {
    workers.forEach(function (w) { w.terminate(); });
    workers = [];
    setTimeout(function () { done(search(challenge, bits, 0, 1)); });
  }
  try {
    var src = URL.createObjectURL(new Blob(["var search = " + search + "; onmessage = function (e) { postMessage(search.apply(null, e.data)); };"], { type: "text/javascript" }));
    var threads = Math.min(navigator.hardwareConcurrency || 1, 8);
    for (var t = 0; t < threads; t++) {
      var wk = new Worker(src);
      wk.onmessage = function (e) { done(e.data); };
      wk.onerror = function () { if (workers.length) fallback(); };
      wk.postMessage([challenge, bits, t, threads]);
      workers.push(wk);
    }
  } catch (e) {
    fallback();
  }
})();
