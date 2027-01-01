# Notices

This project is licensed under MIT OR Apache-2.0, at your option: [LICENSE](LICENSE) holds the MIT text, [LICENSE-APACHE](LICENSE-APACHE) the Apache text.

`vectors/` also holds text and data copied from the works below, and `homelab/ui/font/` the fonts of the pages. Some crates repeat published keys and values in the tests in their `src/` and carry this file; its paths are those of the repository. What is copied keeps the terms of its work, and the project's own licence does not cover it. A test or a comment elsewhere that repeats names, words or examples takes them from the same works: "quoted" below means that. A limit or a rule that is only cited by its section is not listed.

## Apache License, Version 2.0

`Apache-2.0`, <https://www.apache.org/licenses/LICENSE-2.0>

> You must give any other recipients of the Work or Derivative Works a copy of this License

One of the two licences of the project's own files. The works listed below each carry the copy their project publishes; none of them has a NOTICE file.

- **Project Wycheproof**, by The Wycheproof Authors: <https://github.com/C2SP/wycheproof>
  - notice: Copyright 2016-2026 The Wycheproof Authors
  - licence: Apache-2.0, in [vectors/wycheproof/LICENSE](vectors/wycheproof/LICENSE)
  - copied to `vectors/wycheproof/`; changes: none
  - copied to `vectors/jose-derived/`; changes: own cases; only keys are copied

- **Android Key Attestation Sample**, by The Android Open Source Project: <https://github.com/google/android-key-attestation>
  - notice: Copyright 2019, The Android Open Source Project, Inc.
  - licence: Apache-2.0, in [vectors/android-key-attestation/LICENSE](vectors/android-key-attestation/LICENSE)
  - copied to `vectors/android-key-attestation/`; changes: none

## Creative Commons CC0 1.0 Universal

`CC0-1.0`, <https://creativecommons.org/publicdomain/zero/1.0/legalcode>

> Affirmer hereby overtly, fully, permanently, irrevocably and unconditionally waives, abandons, and surrenders all of Affirmer's Copyright and Related Rights

The waiver asks for nothing; its text comes with the work.

- **Argon2 reference source code package**, by Daniel Dinu, Dmitry Khovratovich, Jean-Philippe Aumasson, Samuel Neves: <https://github.com/P-H-C/phc-winner-argon2>
  - notice: Copyright 2015 Daniel Dinu, Dmitry Khovratovich, Jean-Philippe Aumasson, and Samuel Neves
  - licence: CC0-1.0 OR Apache-2.0, in [vectors/phc-winner-argon2/LICENSE](vectors/phc-winner-argon2/LICENSE)
  - copied to `vectors/phc-winner-argon2/`; changes: the Argon2id version 19 test values of src/test.c, taken out of the C source and written as JSON (2026-11-28)

- **Community Cryptography Test Vectors: age**, by the age Authors: <https://github.com/C2SP/CCTV>
  - notice: Copyright (c) 2022 The age Authors
  - licence: 0BSD OR CC0-1.0 OR Unlicense, taken here under CC0-1.0
  - copied to `vectors/cctv-age/`; changes: files of age/testdata written as JSON (2026-12-27 and 2027-01-01)

## IETF Trust Legal Provisions Relating to IETF Documents (BCP 78)

`LicenseRef-IETF-Trust`, <https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5/>

> to copy, publish, display and distribute unmodified portions of IETF Contributions and IETF Documents and translations thereof, provided that: (x) each such portion is clearly attributed to IETF and identifies the RFC or other IETF Document or IETF Contribution from which it is taken, (y) all IETF legends, legal notices and indications of authorship contained in the original IETF RFC must also be included where any substantial portion of the text of an IETF RFC, and in any event where more than one-fifth of such text, is reproduced in a single document or series of related documents.

Sentences of an RFC are copied unmodified. JSON, CBOR and tables of values are Code Components (https://trustee.ietf.org/documents/trust-legal-provisions/code-components-list-3/) and are used, changed ones included, under the Revised BSD License below, whose copyright line is the one of each RFC. A token or a key printed outside those forms is copied as an unmodified portion, and a refusal case that alters one is data of this project. RFC 6979 and RFC 9106 are of the Independent and IRTF streams: section 8 of the provisions grants copying and changing them without the Code Component terms. An RFC published before September 2021 prints "Simplified" where the legend below says "Revised"; the licence is the same.

- **RFC 6238: TOTP: Time-Based One-Time Password Algorithm**, by D. M'Raihi, S. Machani, M. Pei, J. Rydell: <https://www.rfc-editor.org/rfc/rfc6238.txt>
  - notice: Copyright (c) 2011 IETF Trust and the persons identified as the document authors. All rights reserved.
  - copied to `vectors/rfc6238/`
  - copied to `vectors/factor-derived/`

- **RFC 6749: The OAuth 2.0 Authorization Framework**, by D. Hardt, Ed.: <https://www.rfc-editor.org/rfc/rfc6749.txt>
  - notice: Copyright (c) 2012 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

- **RFC 6750: The OAuth 2.0 Authorization Framework: Bearer Token Usage**, by M. Jones, D. Hardt: <https://www.rfc-editor.org/rfc/rfc6750.txt>
  - notice: Copyright (c) 2012 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

- **RFC 6979: Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA)**, by T. Pornin: <https://www.rfc-editor.org/rfc/rfc6979.txt>
  - notice: Copyright (c) 2013 IETF Trust and the persons identified as the document authors. All rights reserved.
  - copied to `vectors/webauthn-rp-derived/`; changes: own cases; a case quotes the step it tests, unmodified

- **RFC 7515: JSON Web Signature (JWS)**, by M. Jones, J. Bradley, N. Sakimura: <https://www.rfc-editor.org/rfc/rfc7515.txt>
  - notice: Copyright (c) 2015 IETF Trust and the persons identified as the document authors. All rights reserved.
  - copied to `vectors/rfc7515/`
  - copied to `vectors/jose-derived/`; changes: own cases; only keys are copied
  - copied to `vectors/node-interop/`

- **RFC 7516: JSON Web Encryption (JWE)**, by M. Jones, J. Hildebrand: <https://www.rfc-editor.org/rfc/rfc7516.txt>
  - notice: Copyright (c) 2015 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

- **RFC 7517: JSON Web Key (JWK)**, by M. Jones: <https://www.rfc-editor.org/rfc/rfc7517.txt>
  - notice: Copyright (c) 2015 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

- **RFC 7518: JSON Web Algorithms (JWA)**, by M. Jones: <https://www.rfc-editor.org/rfc/rfc7518.txt>
  - notice: Copyright (c) 2015 IETF Trust and the persons identified as the document authors. All rights reserved.
  - copied to `vectors/rfc7518/`
  - copied to `vectors/node-interop/`

- **RFC 7519: JSON Web Token (JWT)**, by M. Jones, J. Bradley, N. Sakimura: <https://www.rfc-editor.org/rfc/rfc7519.txt>
  - notice: Copyright (c) 2015 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

- **RFC 7520: Examples of Protecting Content Using JSON Object Signing and Encryption (JOSE)**, by M. Miller: <https://www.rfc-editor.org/rfc/rfc7520.txt>
  - notice: Copyright (c) 2015 IETF Trust and the persons identified as the document authors. All rights reserved.
  - copied to `vectors/rfc7520/`
  - copied to `vectors/jose-derived/`; changes: own cases; only keys are copied
  - copied to `vectors/node-interop/`

- **RFC 7523: JSON Web Token (JWT) Profile for OAuth 2.0 Client Authentication and Authorization Grants**, by M. Jones, B. Campbell, C. Mortimore: <https://www.rfc-editor.org/rfc/rfc7523.txt>
  - notice: Copyright (c) 2015 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

- **RFC 7636: Proof Key for Code Exchange by OAuth Public Clients**, by N. Sakimura, Ed., J. Bradley, N. Agarwal: <https://www.rfc-editor.org/rfc/rfc7636.txt>
  - notice: Copyright (c) 2015 IETF Trust and the persons identified as the document authors. All rights reserved.
  - copied to `vectors/rfc7636/`

- **RFC 7638: JSON Web Key (JWK) Thumbprint**, by M. Jones, N. Sakimura: <https://www.rfc-editor.org/rfc/rfc7638.txt>
  - notice: Copyright (c) 2015 IETF Trust and the persons identified as the document authors. All rights reserved.
  - copied to `vectors/rfc7638/`

- **RFC 8037: CFRG Elliptic Curve Diffie-Hellman (ECDH) and Signatures in JSON Object Signing and Encryption (JOSE)**, by I. Liusvaara: <https://www.rfc-editor.org/rfc/rfc8037.txt>
  - notice: Copyright (c) 2017 IETF Trust and the persons identified as the document authors. All rights reserved.
  - copied to `vectors/rfc8037/`
  - copied to `vectors/jose-derived/`; changes: own cases; only keys are copied
  - copied to `vectors/node-interop/`

- **RFC 8176: Authentication Method Reference Values**, by M. Jones, P. Hunt, A. Nadalin: <https://www.rfc-editor.org/rfc/rfc8176.txt>
  - notice: Copyright (c) 2017 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

- **RFC 8414: OAuth 2.0 Authorization Server Metadata**, by M. Jones, N. Sakimura, J. Bradley: <https://www.rfc-editor.org/rfc/rfc8414.txt>
  - notice: Copyright (c) 2018 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

- **RFC 8628: OAuth 2.0 Device Authorization Grant**, by W. Denniss, J. Bradley, M. Jones, H. Tschofenig: <https://www.rfc-editor.org/rfc/rfc8628.txt>
  - notice: Copyright (c) 2019 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

- **RFC 8707: Resource Indicators for OAuth 2.0**, by B. Campbell, J. Bradley, H. Tschofenig: <https://www.rfc-editor.org/rfc/rfc8707.txt>
  - notice: Copyright (c) 2020 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

- **RFC 8949: Concise Binary Object Representation (CBOR)**, by C. Bormann, P. Hoffman: <https://www.rfc-editor.org/rfc/rfc8949.txt>
  - notice: Copyright (c) 2020 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

- **RFC 9052: CBOR Object Signing and Encryption (COSE): Structures and Process**, by J. Schaad: <https://www.rfc-editor.org/rfc/rfc9052.txt>
  - notice: Copyright (c) 2022 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

- **RFC 9053: CBOR Object Signing and Encryption (COSE): Initial Algorithms**, by J. Schaad: <https://www.rfc-editor.org/rfc/rfc9053.txt>
  - notice: Copyright (c) 2022 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

- **RFC 9068: JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens**, by V. Bertocci: <https://www.rfc-editor.org/rfc/rfc9068.txt>
  - notice: Copyright (c) 2021 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

- **RFC 9106: Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications**, by A. Biryukov, D. Dinu, D. Khovratovich, S. Josefsson: <https://www.rfc-editor.org/rfc/rfc9106.txt>
  - notice: Copyright (c) 2021 IETF Trust and the persons identified as the document authors. All rights reserved.
  - copied to `vectors/rfc9106/`

- **RFC 9207: OAuth 2.0 Authorization Server Issuer Identification**, by K. Meyer zu Selhausen, D. Fett: <https://www.rfc-editor.org/rfc/rfc9207.txt>
  - notice: Copyright (c) 2022 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

- **RFC 9964: ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)**, by M. Prorock, O. Steele: <https://www.rfc-editor.org/rfc/rfc9964.txt>
  - notice: Copyright (c) 2026 IETF Trust and the persons identified as the document authors. All rights reserved.
  - copied to `vectors/rfc9964/`; changes: of the examples of appendix A.2 `key`, `raw_to_be_signed` and `raw_signature` only, their folded lines joined
  - copied to `vectors/jose-derived/`; changes: own cases; only keys are copied

- **RFC 10070: Updates to OAuth 2.0 JSON Web Token (JWT) Client Authentication and Assertion-Based Authorization Grants**, by M.B. Jones, B. Campbell, C. Mortimore, F. Skokan: <https://www.rfc-editor.org/rfc/rfc10070.txt>
  - notice: Copyright (c) 2026 IETF Trust and the persons identified as the document authors. All rights reserved.
  - quoted in comments and tests

The notice:

```text
This document is subject to BCP 78 and the IETF Trust’s Legal Provisions Relating to IETF Documents (https://trustee.ietf.org/license-info) in effect on the date of publication of this document. Please review these documents carefully, as they describe your rights and restrictions with respect to this document. Code Components extracted from this document must include Revised BSD License text as described in Section 4.e of the Trust Legal Provisions and are provided without warranty as described in the Revised BSD License.

BSD License:

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
* Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
* Neither the name of Internet Society, IETF or IETF Trust, nor the names of specific contributors, may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS “AS IS” AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## SIL Open Font License, Version 1.1

`OFL-1.1`, <https://openfontlicense.org>

> Original or Modified Versions of the Font Software may be bundled, redistributed and/or sold with any software, provided that each copy contains the above copyright notice and this license.

The fonts stay under this licence in a deployment too, which sends them to browsers: each file names its copyright holder and its licence in itself, and so does the style sheet.

- **Geist and Geist Mono**, version 1.10.0 of the npm package `geist`, by Vercel, in collaboration with basement.studio: <https://github.com/vercel/geist-font>
  - notice: Copyright (c) 2023 Vercel, in collaboration with basement.studio
  - notice in the files: Copyright 2024 The Geist Project Authors (https://github.com/vercel/geist-font)
  - licence: OFL-1.1, in [homelab/ui/font/LICENSE](homelab/ui/font/LICENSE)
  - copied to `homelab/ui/font/`; changes: none to the bytes; the files have names of our own

## BCP 78 as published in RFC 3978

`LicenseRef-BCP78-2005`, <https://www.rfc-editor.org/rfc/rfc3978.txt>

> This document is subject to the rights, licenses and restrictions contained in BCP 78, and except as set forth therein, the authors retain all their rights.

The RFC predates the IETF Trust Legal Provisions, and BCP 78 of its time grants the reader no right to copy or change its text outside the IETF process. Only the test secret and the ten 6-digit results of its appendix D are here, no sentence of it; vectors/tools/derive_factor.py computes the same ten results from the algorithm.

- **RFC 4226: HOTP: An HMAC-Based One-Time Password Algorithm**, by D. M'Raihi, M. Bellare, F. Hoornaert, D. Naccache, O. Ranen: <https://www.rfc-editor.org/rfc/rfc4226.txt>
  - notice: Copyright (C) The Internet Society (2005).
  - copied to `vectors/rfc4226/`

The notice:

```text
This document is subject to the rights, licenses and restrictions contained in BCP 78, and except as set forth therein, the authors retain all their rights.

This document and the information contained herein are provided on an "AS IS" basis and THE CONTRIBUTOR, THE ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE INTERNET SOCIETY AND THE INTERNET ENGINEERING TASK FORCE DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE USE OF THE INFORMATION HEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.
```

## Copying Conditions of RFC 4648 (section 15)

`LicenseRef-RFC4648-section-15`, <https://www.rfc-editor.org/rfc/rfc4648.txt>

> redistributed derivative works do not contain misleading author or version information and do not falsely purport to be IETF RFC documents

Only the test vectors of section 10 are copied, one of the sections the grant names.

- **RFC 4648: The Base16, Base32, and Base64 Data Encodings**, by S. Josefsson: <https://www.rfc-editor.org/rfc/rfc4648.txt>
  - notice: Copyright (c) 2000-2006 Simon Josefsson
  - quoted in a test

The notice:

```text
Regarding the abstract and sections 1, 3, 8, 10, 12, 13, and 14 of this document, that were written by Simon Josefsson ("the author", for the remainder of this section), the author makes no guarantees and is not responsible for any damage resulting from its use. The author grants irrevocable permission to anyone to use, modify, and distribute it in any way that does not diminish the rights of anyone else to use, modify, and distribute it, provided that redistributed derivative works do not contain misleading author or version information and do not falsely purport to be IETF RFC documents. Derivative works need not be licensed under similar terms.
```

## W3C Software and Document License

`LicenseRef-W3C-2023`, <https://www.w3.org/copyright/software-license-2023/>

> provided that you include the following on ALL copies of the work or portions thereof, including modifications: The full text of this NOTICE in a location viewable to users of the redistributed or derivative work.

The full notice is below and each work carries the statement the licence asks for. What was changed is said beside each file.

- **Web Authentication: An API for accessing Public Key Credentials, Level 3, W3C Recommendation, 25 August 2026**, by Tim Cappalli, Akshay Kumar, Emil Lundberg, Matthew Miller, Pascoe, Nina Satragno (editors): <https://www.w3.org/TR/2026/REC-webauthn-3-20260825/>
  - notice: This software or document includes material copied from or derived from Web Authentication: An API for accessing Public Key Credentials, Level 3, https://www.w3.org/TR/2026/REC-webauthn-3-20260825/. Copyright © 2026 World Wide Web Consortium. https://www.w3.org/copyright/software-license-2023/
  - copied to `vectors/w3c-webauthn-3/`; changes: the values of section 16.2 written as JSON, and copies with one value altered that must be refused
  - copied to `vectors/w3c-webauthn-3/`; changes: the examples of section 16 written as JSON
  - copied to `vectors/webauthn-rp-derived/`; changes: own cases; a case quotes the step it tests, unmodified

The notice:

```text
License

By obtaining and/or copying this work, you (the licensee) agree that you have read, understood, and will comply with the following terms and conditions.

Permission to copy, modify, and distribute this work, with or without modification, for any purpose and without fee or royalty is hereby granted, provided that you include the following on ALL copies of the work or portions thereof, including modifications:
* The full text of this NOTICE in a location viewable to users of the redistributed or derivative work.
* Any pre-existing intellectual property disclaimers, notices, or terms and conditions. If none exist, the W3C software and document short notice should be included.
* Notice of any changes or modifications, through a copyright statement on the new code or document such as "This software or document includes material copied from or derived from [title and URI of the W3C document]. Copyright © [$year-of-document] World Wide Web Consortium. https://www.w3.org/copyright/software-license-2023/"

Disclaimers

THIS WORK IS PROVIDED "AS IS," AND COPYRIGHT HOLDERS MAKE NO REPRESENTATIONS OR WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO, WARRANTIES OF MERCHANTABILITY OR FITNESS FOR ANY PARTICULAR PURPOSE OR THAT THE USE OF THE SOFTWARE OR DOCUMENT WILL NOT INFRINGE ANY THIRD PARTY PATENTS, COPYRIGHTS, TRADEMARKS OR OTHER RIGHTS.

COPYRIGHT HOLDERS WILL NOT BE LIABLE FOR ANY DIRECT, INDIRECT, SPECIAL OR CONSEQUENTIAL DAMAGES ARISING OUT OF ANY USE OF THE SOFTWARE OR DOCUMENT.

The name and trademarks of copyright holders may NOT be used in advertising or publicity pertaining to the work without specific, written prior permission. Title to copyright in this work will at all times remain with copyright holders.
```

## OpenID Foundation copyright licence

`LicenseRef-OIDF`, <https://openid.net/specs/openid-connect-core-1_0.html#Notices>

> solely for the purposes of (i) developing specifications, and (ii) implementing Implementers Drafts and Final Specifications based on such documents, provided that attribution be made to the OIDF as the source of the material, but that such attribution does not indicate an endorsement by the OIDF

The texts are here to implement the specifications, and this file attributes them to the OpenID Foundation (OIDF), which does not endorse this project. The purpose limit binds everyone who receives a copy: MIT and Apache-2.0 do not lift it.

- **OpenID Connect Core 1.0 incorporating errata set 2**, by N. Sakimura, J. Bradley, M. Jones, B. de Medeiros, C. Mortimore: <https://openid.net/specs/openid-connect-core-1_0.html>
  - notice: Copyright (c) 2023 The OpenID Foundation.
  - copied to `vectors/oidc-core/`

- **OpenID Connect Discovery 1.0 incorporating errata set 2**, by N. Sakimura, J. Bradley, M. Jones, E. Jay: <https://openid.net/specs/openid-connect-discovery-1_0.html>
  - notice: Copyright (c) 2023 The OpenID Foundation.
  - quoted in comments and tests

- **OpenID Connect RP-Initiated Logout 1.0**, by M. Jones, B. de Medeiros, N. Agarwal, N. Sakimura, J. Bradley: <https://openid.net/specs/openid-connect-rpinitiated-1_0.html>
  - notice: Copyright (c) 2022 The OpenID Foundation.
  - quoted in comments and tests

- **OpenID Connect Back-Channel Logout 1.0 incorporating errata set 1**, by M. Jones, J. Bradley: <https://openid.net/specs/openid-connect-backchannel-1_0.html>
  - notice: Copyright (c) 2023 The OpenID Foundation.
  - quoted in comments and tests

- **OpenID Connect Extended Authentication Profile (EAP) ACR Values 1.0**, by M.B. Jones: <https://openid.net/specs/openid-connect-eap-acr-values-1_0.html>
  - notice: Copyright (c) 2025 The OpenID Foundation.
  - quoted in comments and tests

The notice:

```text
The OpenID Foundation (OIDF) grants to any Contributor, developer, implementer, or other interested party a non-exclusive, royalty free, worldwide copyright license to reproduce, prepare derivative works from, distribute, perform and display, this Implementers Draft or Final Specification solely for the purposes of (i) developing specifications, and (ii) implementing Implementers Drafts and Final Specifications based on such documents, provided that attribution be made to the OIDF as the source of the material, but that such attribution does not indicate an endorsement by the OIDF.

The technology described in this specification was made available from contributions from various sources, including members of the OpenID Foundation and others. Although the OpenID Foundation has taken steps to help ensure that the technology is available for distribution, it takes no position regarding the validity or scope of any intellectual property or other rights that might be claimed to pertain to the implementation or use of the technology described in this specification or the extent to which any license under such rights might or might not be available; neither does it represent that it has made any independent effort to identify any such rights. The OpenID Foundation and the contributors to this specification make no (and hereby expressly disclaim any) warranties (express, implied, or otherwise), including implied warranties of merchantability, non-infringement, fitness for a particular purpose, or title, related to this specification, and the entire risk as to implementing this specification is assumed by the implementer. The OpenID Intellectual Property Rights policy requires contributors to offer a patent promise not to assert certain patent claims against other contributors and against implementers. The OpenID Foundation invites any interested party to bring to its attention any copyrights, patents, patent applications, or other proprietary rights that may cover technology that may be required to practice this specification.
```

## NIST software licence of ACVP-Server

`LicenseRef-NIST-software`, <https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/README.md#license>

> Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.

The source is the National Institute of Standards and Technology.

- **ACVP-Server**, by National Institute of Standards and Technology: <https://github.com/usnistgov/ACVP-Server>
  - notice: NIST-developed software is provided by NIST as a public service.
  - copied to `vectors/acvp/`; changes: keyGen: the ML-DSA-65 cases only, as one flat list, without `deferred` and `sk` (2026-12-21); sigVer: the ML-DSA-65 cases of the external interface without prehash only, as one flat list, without `deferred`, `sk` and `hashAlg`, and those of ML-DSA-44 and ML-DSA-87 likewise in a file of their own, with `parameterSet` in each case (2026-12-27)

The notice: [vectors/acvp/LICENSE](vectors/acvp/LICENSE).

## MIT License

`MIT`, <https://opensource.org/license/mit>

- **Webauthn Framework**, by Spomky-Labs: <https://github.com/web-auth/webauthn-framework>
  - notice: Copyright (c) 2018-2022 Spomky-Labs
  - licence: MIT, in [vectors/webauthn-recorded/LICENSE.webauthn-framework](vectors/webauthn-recorded/LICENSE.webauthn-framework)
  - copied to `vectors/webauthn-recorded/webauthn-framework.json`; changes: made once (2026-12-27): the responses written as cases of this crate, their octets unchanged as hexadecimal; `source` names the file each is in; the registration of `windows-hello-rs256`, whose source holds the key and the sign-in alone, is made here around that key

- **SimpleWebAuthn**, by Matthew Miller: <https://github.com/MasterKale/SimpleWebAuthn>
  - notice: Copyright (c) 2020 Matthew Miller
  - licence: MIT, in [vectors/webauthn-recorded/LICENSE.simplewebauthn](vectors/webauthn-recorded/LICENSE.simplewebauthn)
  - copied to `vectors/webauthn-recorded/simplewebauthn.json`; changes: made once (2026-12-27): the responses written as cases of this crate, their octets unchanged as hexadecimal; `source` names the file each is in

The scripts of the administrators' pages hold the packages below, which `homelab/ui/package-lock.json` names with their versions. Their licence has the words of [LICENSE](LICENSE) under these notices; changes: bundled and made smaller.

- **React**, the packages `react`, `react-dom`, `scheduler` and `use-sync-external-store`: <https://github.com/facebook/react>
  - notice: Copyright (c) Meta Platforms, Inc. and affiliates.
- **Base UI**, the packages `@base-ui/react` and `@base-ui/utils`: <https://github.com/mui/base-ui>
  - notice: Copyright (c) 2019 Material-UI SAS
- **Floating UI**, the packages `@floating-ui/core`, `@floating-ui/dom`, `@floating-ui/react-dom` and `@floating-ui/utils`: <https://github.com/floating-ui/floating-ui>
  - notice: Copyright (c) 2021-present Floating UI contributors
- **Lexical**, the packages `lexical`, `@lexical/a11y`, `@lexical/clipboard`, `@lexical/dragon`, `@lexical/extension`, `@lexical/history`, `@lexical/html`, `@lexical/list`, `@lexical/rich-text`, `@lexical/selection` and `@lexical/utils`: <https://github.com/facebook/lexical>
  - notice: Copyright (c) Meta Platforms, Inc. and affiliates.
- **Preact Signals**, the package `@preact/signals-core`: <https://github.com/preactjs/signals>
  - notice: Copyright (c) 2022-present Preact Team
- **Rolldown**, of whose package `rolldown` the scripts have the few lines that join them: <https://github.com/rolldown/rolldown>
  - notice: Copyright (c) 2024-present VoidZero Inc. & Contributors

## BSD 2-Clause License

`BSD-2-Clause`, <https://opensource.org/license/bsd-2-clause>

- **java-webauthn-server**, by Yubico AB: <https://github.com/Yubico/java-webauthn-server>
  - notice: Copyright (c) 2014-2018, Yubico AB. All rights reserved.
  - licence: BSD-2-Clause, in [vectors/webauthn-recorded/LICENSE.java-webauthn-server](vectors/webauthn-recorded/LICENSE.java-webauthn-server)
  - copied to `vectors/webauthn-recorded/java-webauthn-server.json` and `vectors/webauthn-recorded/yubikey-ml-dsa.json`; changes: made once (2026-12-27): the responses written as cases of this crate, their octets unchanged as hexadecimal; `source` names the file each is in; with the roots of Apple, Microsoft and Yubico, certificates that sources simplewebauthn, java-webauthn-server and webauthn-framework hold

## BSD 3-Clause License

`BSD-3-Clause`, <https://opensource.org/license/bsd-3-clause>

- **py_webauthn**, by Duo Security, Inc.: <https://github.com/duo-labs/py_webauthn>
  - notice: Copyright (c) 2017-2021 Duo Security, Inc. All rights reserved.
  - licence: BSD-3-Clause, in [vectors/webauthn-recorded/LICENSE.py_webauthn](vectors/webauthn-recorded/LICENSE.py_webauthn)
  - copied to `vectors/webauthn-recorded/py_webauthn.json`; changes: made once (2026-12-27): the responses written as cases of this crate, their octets unchanged as hexadecimal; `source` names the file each is in; the registration of `es384-key`, whose source holds the key and the sign-in alone, is made here around that key
