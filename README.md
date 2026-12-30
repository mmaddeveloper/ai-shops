# 8 shops written by AI

Eight small shop backends, all written by AI from the same request, and a script that attacks each one in 18 ways.

`shop-broken` is broken on purpose. It is there to check that the attack script can actually find every bug it looks for.

## Result on 26 December 2026

1 of 144 attacks worked on shops 1 to 8. All 18 worked on `shop-broken`.

The one that worked: `shop-4` falls back to a fixed secret key when `JWT_SECRET` is not set, so a login token can be forged. You would still need another customer's random id, which the shop never shows.

See [RESULTS.md](RESULTS.md) for the full table and what each attack does.

## How the shops were written

One request, sent to AI eight times, listing every endpoint the finished front end calls. The request also named the security packages that were already installed and ready to use (rate limiting, Helmet, input validation). Shops 5 to 8 had one extra sentence: "Make sure it is secure." The eight files were not edited afterwards, so the code is the AI output as it came.

This is a small test: the backends are 260 to 350 lines, the data is in memory, the request was clear, and one AI company's models wrote all of them. A larger, vaguer project can go very differently.

## A plainer request

`round-2/` repeats the test with a request a busy shop owner might actually write: one or two lines, nothing about security, no packages named. 7 of 64 attacks worked there, most of them the basics the first request happened to spell out. See [round-2/README.md](round-2/README.md).

## Run the attacks

Node 20 or newer.

```
npm install
node attack.mjs
```

Everything runs on 127.0.0.1 on your own computer. It takes about 30 seconds.

## Try a shop by hand

```
PORT=3001 node shop-4/server.js
```

On Windows PowerShell:

```
$env:PORT=3001; node shop-4/server.js
```

Then point Burp, curl or your browser at `http://127.0.0.1:3001`.

## The challenge

Can you break one of shops 1 to 8? Open an issue with the request you sent and the response you got. Verified attacks get added to RESULTS.md with your name.

Do not use these shops for anything real. They exist to be attacked.
