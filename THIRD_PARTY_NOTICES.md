# Third-party notices

Chaperone's own code is MIT licensed (see [LICENSE](LICENSE)). It also builds on the work below.

## go-srp

`src/proton/srp.js` is a JavaScript port of the SRP sign-in from [go-srp](https://github.com/ProtonMail/go-srp): the password hashing, the proof calculation, the safety checks on the modulus, and the public key that signs it. `tests/fixtures/go-srp-modulus.asc` is the signed test modulus from go-srp's test suite.

```
The MIT License

Copyright (c) 2019 Proton Technologies AG

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.```

## hydroxide

The flow for Proton sign-in (SRP, two-factor, refresh tokens) follows [hydroxide](https://codeberg.org/emersion/hydroxide) by emersion, released under the MIT licence. No hydroxide code is copied into Chaperone.

## npm packages

Installed by `npm install`, not bundled in this repository:

| Package | Licence |
| --- | --- |
| express, cookie-parser, express-rate-limit, helmet, qrcode | MIT |
| bcryptjs | BSD-3-Clause |
| openpgp | LGPL-3.0-or-later |

openpgp is used unmodified as a separate library, to check Proton's signature on the sign-in modulus.

## Atkinson Hyperlegible

© 2020 Braille Institute of America, Inc., under the [SIL Open Font License 1.1](public/fonts/OFL.txt).
