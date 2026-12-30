# Round 2: the same shops, asked for plainly

In the [first test](../) 1 of 144 attacks worked on 8 AI-written shops. Those shops came from a detailed request that listed every endpoint, named the security packages to use (rate limiting, Helmet, input validation), and for half of them added "Make sure it is secure."

This round asks the way a busy shop owner might: one short request ([request.txt](request.txt)), nothing about security, no packages named.

4 new shops, 16 attacks each, 64 in all. **7 worked.**

## What worked

- **All 4:** no limit on login attempts (150 wrong passwords in a row, never blocked).
- **plain-3 and plain-4:** the admin password is written into the code (`admin` and `admin12345`). It opens every customer's orders and email. It is used only when the owner sets no password of their own, and both builds did say so in their closing note.
- **plain-4:** one request to the path `//` takes the server fully down (uncaught error, the process exits). No login needed.

## What did not work, on any of the four

Pay your own price, order a negative or fractional quantity, use the coupon twice, cancel for a double refund, 20 cancels at once, refund the full price after a discount, set your own balance at sign-up, read or cancel another customer's order, sign up as admin.

## The honest part

The no-lockout result is partly on the request, not the model: the first test named the rate limiter, this one named nothing. The hardcoded admin password and the crash are different, and no request should have to warn against those.

## Run it

Node 20 or newer. Everything runs on 127.0.0.1 on your own computer, in about 30 seconds.

```
node attack.mjs
```

Each shop runs in its own process on its own port. `plain-broken` is built from `plain-3` with its checks removed (see [make-broken.mjs](make-broken.mjs)); it is there to confirm the attacks really fire, and all 16 work on it.

## How the shops were written

Written by AI (Claude): `plain-1`, `plain-2` by the larger model, `plain-3`, `plain-4` by the smaller one. The files were not edited after they were generated. The attack script had AI help too, so it may miss things.

Do not use these shops for anything real. They exist to be attacked.
