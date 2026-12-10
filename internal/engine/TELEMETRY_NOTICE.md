# Adapted telemetry sources

`telemetry.ts` is adapted from Supabase Edge Runtime commit
c662d97c2e57c42d1f6a94fb1951ff6c730d8010, vendor/deno_telemetry/telemetry.ts.
Its Deno implementation is MIT licensed; the embedded W3C propagation code
retains its OpenTelemetry Apache-2.0 notice. `telemetry-primordials.js` is
adapted from Deno core 0.324.0, 00_primordials.js, with its Deno/Node MIT notices.
See DENO_LICENSE and APACHE_LICENSE. Go Edge changes isolate the primordials,
replace native Rust ops with the independent engine adapter, guard one-time
initialization, and adapt Promise.try for Deno 2.1.4. No Supabase Rust runtime
or telemetry exporter is linked or executed by Go Edge Runtime.
