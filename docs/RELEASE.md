# How to release

## Once, before the first release

1. Make an account on [pypi.org](https://pypi.org), with two-factor authentication.
2. On PyPI, open **Publishing** in the menu of your account, and add a pending publisher for GitHub:

   | Field | Value |
   |---|---|
   | Project name on PyPI | `backstop-detect` |
   | Owner | `SidharthX-OPS` |
   | Repository | `backstop` |
   | Workflow | `release.yml` |
   | Environment | `pypi` |

   From then on, PyPI takes the package from this workflow only. There is no password and no key that could be stolen. The name is not reserved before the first release: if somebody else takes it, the release fails and nothing is published.
3. *Done on 24 December 2026.* On GitHub, open **Settings**, **Environments**, and make an environment called `pypi`. Name yourself under **Required reviewers**, and allow only tags that begin with `v`. So nothing is published before you have pressed a button. The workflow looks for the reviewer, and publishes nothing if there is none.
4. *Done on 24 December 2026.* On GitHub, open **Settings**, **Advanced Security**, and switch on **Private vulnerability reporting**. [SECURITY.md](../SECURITY.md) sends people there.

## Every time

1. Three places name the version. Take `.dev0` out of `src/backstop/__init__.py` and "(not released yet)" out of the top of `CHANGELOG.md`. Then write the version into the example in `README.md`. A test fails if they disagree. For the first release, the README also changes from the address on GitHub to `backstop-detect`. Pull request 9 holds all of this for v0.1.0.
2. Merge, and wait until the build of `main` is green.
3. Tag that commit: `git tag v0.1.0`, then `git push origin v0.1.0`.
4. The workflow `release` runs all tests, builds the package, and tries it in an empty environment. Then it waits for you. Look at the run, and approve it.
5. The last job installs the package from PyPI, on Linux and Windows, and runs it.
6. Afterwards, begin the next version: `.dev0` in the code, and a new entry with "(not released yet)" at the top of the changelog.

A version on PyPI can never be replaced. If something is wrong with it, mark it there as yanked, repair it, and release the next number.

## What the signature proves

Every file on PyPI carries a signed statement: it was built by this workflow, in this repository, from this commit. So nobody can put another file in its place. It says nothing about the code in that commit. Whoever controls the GitHub account can release bad code with a good signature.
