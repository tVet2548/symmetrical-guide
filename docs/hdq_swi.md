<!-- coderabbit-ai-generated:v1 -->

# D10 battery interface

## AppleHDQGasGauge: SWI arbitration

Offsets below are kernel PCs minus 0xfffffff000000000. In devicetree.d10ap.raw, /arm-io/uart5/gas-gauge (0xe92c) has two distinct functions: function-battery_swi at 0xea50 (GPIO phandle 0x17, pin 0xad), and function-battery_swi_request at 0xeb30 (phandle 0x4e, selector 0x4844516d). The latter resolves to /arm-io/i2c1/tigris, charger,sn2400, at 0x1260c.

AppleHDQGasGauge resolves both properties at 0x6b17210–238, saving the request function at +0xa0. lockForClient records an owner (+0xa8), skips the call if the request function is absent (0x6b186b4–bc), otherwise passes 1 or 2 to its method +0x78 at 0x6b186e4. Nonzero return logs the observed line 463 error (0x6b186ec–708, string file +0xb727bc), clears the owner, unlocks and returns (0x6b1870c–40).

AppleSN2400Charger recognizes that exact selector at 0x635ea6c–94. Cases 2 and 1 at 0x635eb9c and 0x635ebcc select setHDQInterfaceGated (0x635f078; name file +0x73dc7a). The first operation reads register 7 via 0x635f3e8, one byte sent and one received through provider method +0x558 at 0x635f428. Failure can return immediately at 0x635f0a8. The VM implements controller status without I²C slave data (paravirt_stubs.cpp). The immediate failure is charger arbitration, not an absent GPIO declaration. No runtime trace identifies which individual transaction failed.

At 08:03:02.274 the trace matched SpringBoard main. The first SWI failure followed at 08:03:22.508, then retries at 08:03:28.159 and 08:03:35.687 with more launchd output afterward. This path did not prevent process entry. It is a kernel driver retry, not evidence of a battery daemon crash. No inference about later UI or battery health.