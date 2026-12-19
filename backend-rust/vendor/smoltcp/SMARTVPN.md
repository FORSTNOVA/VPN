# SmartVPN TUN TCP dependency

This directory contains the library sources, build script, readme and 0BSD
license from the published smoltcp 0.12.0 crate. The crate SHA-256 is
dad095989c1533c1c266d9b1e8d70a1329dd3723c3edac6d03bbd67e7bf6f4bb. The normalized
manifest omits example and benchmark targets. Those files are not shipped here.

The only library change is in Socket::last_scaled_window. After window
scaling, the last advertised right edge may precede the next acknowledgement
even though the data fits in the actual receive buffer. Clamp that remaining
space to zero using TCP sequence ordering. The sustained upload and flow
isolation tests are in backend-rust/engine. Remove this path dependency
when an upstream version passes the same tests without the local change.
The separate WARP stack uses its existing smoltcp version.
