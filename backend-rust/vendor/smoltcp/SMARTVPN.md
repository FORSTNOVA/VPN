# SmartVPN TUN TCP dependency

This directory contains the library sources, build script, readme and 0BSD
license from the published smoltcp 0.12.0 crate. The crate SHA-256 is
dad095989c1533c1c266d9b1e8d70a1329dd3723c3edac6d03bbd67e7bf6f4bb. The normalized
manifest omits example and benchmark targets. Those files are not shipped here.

The first local change is in `Socket::last_scaled_window`. After window
scaling, the last advertised right edge may precede the next acknowledgement
even though the data fits in the actual receive buffer. Clamp that remaining
space to zero using TCP sequence ordering. The sustained upload and flow
isolation tests are in backend-rust/engine.

The SmartVPN TCP listener also uses `Socket::new_growing` with the alloc
feature. It keeps the negotiated window independent of the storage currently
allocated for each direction. Owned rings grow on demand, preserving the
wrapped contents and any out-of-order segments. A successful keep-alive
frees empty rings, retaining pending reassembly and unacknowledged data.
Caller-provided fixed buffers in `Socket::new` keep their original behavior.

Check both window scaling and buffer growth before replacing this dependency.
The separate WARP stack uses its existing smoltcp version.
