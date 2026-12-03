# Third-party notices

Holmes v4 is distributed under the MIT `LICENSE` in the repository root. The items below are
kept here so that the origin of third-party material stays visible.

## Design references

- **`xai-org/grok-build`** (Apache-2.0, https://github.com/xai-org/grok-build, read at commit
  `2bdd1d6a`). The native web-intel retrieval added for issue #90 (`crates/holmes-agent/src/web_intel.rs`,
  `crates/holmes-runtime/src/web_fetch.rs`) was written for this repository; no source file was
  copied. Its design follows that project's `web_search` / `web_fetch` tools: the policy-first
  domain-filter resolution (`resolve_filters`), the request parameters of the Responses search
  call, the default-allowlist fetch client with same-host-only redirects, and the `web_fetch`
  cache. The divergences are deliberate and documented on the issue.

## Direct dependencies introduced for #90

- **`htmd`** 0.7 (Apache-2.0, https://github.com/letmutex/htmd) — HTML to Markdown conversion for
  `web_fetch`. See the crate's published license text for the full terms.
