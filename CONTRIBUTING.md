# Contributing to AnchorMesh

A test on a different Linux host, a clearer diagnostic or a small documentation fix can
help someone get a first working route. English and Russian are welcome.

## Start with one observation

- **Tried the lab?** [Report the result](https://github.com/egorchenkov/anchormesh/issues/new?template=demo.yml)
  even if you stopped before the first ping. Include the first unclear instruction.
- **Found a bug?** [Open a reproducible issue](https://github.com/egorchenkov/anchormesh/issues/new?template=bug.yml)
  with the release, environment, smallest steps, expected and observed behavior.
- **Security or data exposure?** Use [private reporting](SECURITY.md). Never post credentials,
  hostnames, addresses, full logs, configuration dumps or customer information.
- **Looking for a small change?** [Find a first issue](https://github.com/egorchenkov/anchormesh/labels/good%20first%20issue).
  Check for an existing pull request and leave a comment if you plan to work on it.

## Send a focused pull request

1. Fork the repository. Start a branch from **main** in your fork. The release tag used in the
   [demo](README.md) is for reproduction. It is a detached checkout.
2. Keep one change per pull request. For a new protocol, policy default or routing mode, open an
   issue first. Explain how older peers should behave. See the [contract](CONTRACT.md).
3. Keep matching English and Russian instructions in sync. If you only speak one language,
   mention which translation needs review. Use synthetic examples and check relative links.
4. From the project root, run the checks that cover the change. Record the commands, results
   and any skipped checks in the pull request.

Run `python3 tests/quick-start-links-test.py` to check inline links to local files on the
landing page and through both quick starts. Inline links include the file path directly,
as in `[Lab guide](demo/README.md)`. The test runs offline with the Python 3 standard library.

For a documentation fix, follow the changed instructions, check both languages and run
`git diff --check`. A small offline smoke test for code changes on Linux is:

```bash
ANCHOR_SITE= python3 tests/plugins-test.py
ANCHOR_SITE= python3 tests/anchor-babel-check-test.py
```

For routing or policy changes, include a regression test and run the [isolated lab](README.md)
from your branch on a disposable Linux VM. Verify both an allowed and a denied flow.
Never point an installation test at a production host. The [English guide](README.en.md#tests)
lists test environments and prerequisites.

Use only material you can contribute under the [Apache-2.0 license](LICENSE).

## По-русски

Команда `python3 tests/quick-start-links-test.py` проверяет ссылки с путём к локальному
файлу прямо в разметке, например `[Демо](demo/README.md)`. Она проверяет весь `README.md`
и оба руководства до конца быстрого старта. Достаточно стандартной библиотеки Python 3,
доступ к сети не нужен.

Можно начать с [отчёта о демо](https://github.com/egorchenkov/anchormesh/issues/new?template=demo.yml)
или исправления одной инструкции. Для правки создайте ветку от `main` в своём форке.
Опишите, что изменилось и как это проверили. Укажите, если нужен перевод. Не прикладывайте
конфигурацию, адреса и журналы целиком. Об уязвимостях сообщайте [конфиденциально](SECURITY.md).
