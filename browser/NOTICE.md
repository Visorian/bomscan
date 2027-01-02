# Notices for bomscan's browser build

The browser build serves bomscan's own code together with the third-party software below. bomscan's own code is in the [Visorian/bomscan](https://github.com/Visorian/bomscan) repository.

Browser builds for Python and Rust read dependency files in a web worker. The worker uses [smol-toml](smol-toml.txt) (BSD-3-Clause) to parse Cargo, uv and Poetry files.

Other browser builds use unkernel with its built-in BusyBox, the WebAssembly cataloger and Go's tools, runtime and standard library sources. The Go license below covers those tools and sources. The browser fetches project inputs from GitHub, GitLab, the public Go module mirror and npm.

## unkernel

The [unkernel](https://github.com/pithings/unkernel) SDK, version `0.3.0-261211-8c60aa6`, from source commit [`8c60aa603a3e57e385b2abc7217702faf9a6cf81`](https://github.com/pithings/unkernel/tree/8c60aa603a3e57e385b2abc7217702faf9a6cf81). The npm package is `MIT AND GPL-2.0-only`. The JavaScript SDK in the build workers uses the MIT license ([unkernel/LICENSE-MIT](unkernel/LICENSE-MIT)).

- **The kernel bundle** `unkernel.wasm`, SHA-256 `462be42ae29e3b0797dbb49fd55bf1a092d8b7f31c4dcd781c42038edd52d61b`, served unmodified from that npm package. It holds Linux 7.3 with unkernel's patches (GPL-2.0-only, [unkernel/LICENSE](unkernel/LICENSE)) and BusyBox 1.37.0 (GPL-2.0) in its base initramfs. The source of the kernel and its patches is in [`kernel/`](https://github.com/pithings/unkernel/tree/8c60aa603a3e57e385b2abc7217702faf9a6cf81/kernel) at that commit, and the BusyBox package is pinned in [`guest/base/pins.sh`](https://github.com/pithings/unkernel/blob/8c60aa603a3e57e385b2abc7217702faf9a6cf81/guest/base/pins.sh), with its source at <https://busybox.net> and in Alpine's [aports](https://gitlab.alpinelinux.org/alpine/aports/-/tree/master/main/busybox).

unkernel's own list of third-party software, with the notices its licenses ask for, is [unkernel/THIRD-PARTY.md](unkernel/THIRD-PARTY.md).

## tsrs

Project builds can compile TypeScript with [tsrs](https://github.com/oxc-project/tsrs), version `7.1.2`, a Rust port of the TypeScript compiler under the Apache License 2.0 ([tsrs/LICENSE](tsrs/LICENSE)). The build workers contain the JavaScript host of its npm package `@tsrs/wasm`. The browser downloads the compiler itself from npm when a build first needs it. tsrs's own list of third-party software is [tsrs/NOTICE.txt](tsrs/NOTICE.txt).

## Browser archive scanner

The WebAssembly cataloger uses [go-containerregistry](go-containerregistry.txt) to read image metadata, [klauspost/compress](compress.txt) for Zstandard and the gzip decoder credited below. The cataloger and its JavaScript runtime include code from Go.

```
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## Image decompression

The Linux engine uses the gzip decoder from `github.com/vahid-sohrabloo/fastcompress` v0.2.10.
It includes a Go port of the DEFLATE decoder from libdeflate.

```
BSD 3-Clause License

Copyright (c) Meta Platforms, Inc. and affiliates.
Copyright (c) 2026 Vahid Sohrabloo (Go port)
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 * Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

 * Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

 * Neither the name Facebook, nor Meta Platforms, nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

Copyright 2016 Eric Biggers
Copyright 2024 Google LLC

Permission is hereby granted, free of charge, to any person
obtaining a copy of this software and associated documentation files
(the "Software"), to deal in the Software without restriction,
including without limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of the Software,
and to permit persons to whom the Software is furnished to do so,
subject to the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
