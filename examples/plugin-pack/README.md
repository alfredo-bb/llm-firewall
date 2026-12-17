# Example plugin: `acme-firewall-pack`

A complete third-party pack in one file, [`acme_pack.py`](acme_pack.py), plus the entry point in
[`pyproject.toml`](pyproject.toml) that makes llm-firewall discover it.

```bash
pip install -e examples/plugin-pack
```

```yaml
# firewall.yaml
packs: [universal, us, acme]
```

Its test is a single line: `assert_pack_is_sound(PACK)` runs the same checks as the built-in
packs. See [docs/adopting.md](../../docs/adopting.md).
