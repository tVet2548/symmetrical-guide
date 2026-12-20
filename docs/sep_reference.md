<!-- coderabbit-ai-generated:v1 -->

# Required 15G77 reference

The [host run](boot_results.md) has no SEP-side exchange to sample after the first state request. Repeating it cannot reveal SEP behavior.

1. Use an authorized D10AP 15G77 test environment with a working SEP and vendor-supported tracing, disposable test storage, and no personal data. Confirm the guest build and driver in [the codec notes](sep_0x12.md).
2. At the AP request and response boundaries (0x6956968 and 0x6956a70 in those notes), collect only selector, sequence, reply flag, signed status, offsets and lengths. Record the client result code and observable lock state separately. Never record context bytes, keys, payloads, credentials or keybag blobs. Assign synthetic labels to handles.
3. Correlate each exchange with the authorized test API call: initial state query, create, save, unload, load, state query, normal unlock, lock, cold restart and reload. Include documented invalid-input and missing-bag cases. Record which labels persist and the ordering of notifications. Confirm selector 3 with a labeled load call.
4. Obtain the service contract for context validation, wrapping algorithm, key hierarchy, integrity checks, error conditions and persistence from the implementation owner or a published specification. Metadata alone cannot establish these. Request synthetic interoperability vectors with public test keys only.
5. Use the verified semantics to implement and test state and error handling before enabling replies. Check key identity on restore and reject missing or mismatched state. Repeat the bounded runner and verify mount and process identity independently of display writes.