# iis-shield

A TCP proxy to put in front of IIS until the December 2026 updates are
installed. It drops connections that carry the NemesIIS exploit
(CVE-2026-142748) or open cleartext HTTP/2, which IIS2Bleed (CVE-2026-145705)
needs. The rules are in `src/shield.rs`, which describes them.

It is a holding measure, not the fix. Install the updates (the .NET Framework
one for NemesIIS, the Windows cumulative one for IIS2Bleed), restart, then
rotate the machine key and anything else in `web.config`.

## Build

On Windows with Rust installed: `cargo build --release`. From Linux, with
llvm-mingw on the path:

    rustup target add x86_64-pc-windows-gnullvm
    CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER=x86_64-w64-mingw32-clang \
        cargo build --release --target x86_64-pc-windows-gnullvm

The result is one static `iis-shield.exe`.

## Run, on the IIS server itself

1. Move the site's binding from `*:80` to `127.0.0.1:8080`, so IIS can only be
   reached through the proxy.
2. Make IIS and ASP.NET show plain error pages to everyone. Behind the proxy
   every client looks local, and local clients get detailed errors with file
   paths and stack traces:

       %windir%\system32\inetsrv\appcmd.exe set config /section:httpErrors /errorMode:Custom

   and `<customErrors mode="On"/>` under `<system.web>` in the site's
   `web.config`.
3. Start the proxy from an elevated prompt (or a scheduled task that runs at
   startup):

       iis-shield.exe --listen 0.0.0.0:80 --upstream 127.0.0.1:8080 --log C:\inetpub\logs\shield.jsonl

4. From another machine: `examples/shield-check.sh http://SERVER`
   must end with "all checks passed".

## What it does not do

- **HTTPS.** Nothing inside TLS can be read, so an exploit sent over HTTPS
  passes. End TLS in front of the proxy, or keep port 443 closed until the
  server is patched. `--shield-tls no-h2` refuses clients that offer HTTP/2,
  which stops IIS2Bleed on a TLS port but also turns away every browser.
- **HTTP/3.** The proxy forwards TCP only. Keep UDP 443 closed in the
  firewall, or set `EnableHttp3` to 0.
- **Client addresses in IIS logs.** IIS sees every request coming from
  127.0.0.1. The proxy's own log has the address of each refused client.
- **Applications that build links from the server port** may write `:8080`
  into redirects.

Tested on Windows Server 2022 with IIS 10 and ASP.NET 4.8.

## Tests

`cargo test` runs the detection tests on any platform; the proxy itself
builds only for Windows.
