# Report a hole

Please don't open an issue about a hole that somebody could use. Open the [Security tab](https://github.com/SidharthX-OPS/backstop/security) of this repository and press **Report a vulnerability**. Only the maintainer can read what you write there. If that button is missing, open an issue that says only that you found a hole, and you will be told where to write.

It is a hole when a file from a stranger makes Backstop run code, read what it should not read, or give a wrong answer: a yes or a no about a log that it could not read in full, or a green check for a rule that got worse. [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) says what was tried and what is left.

Only the newest release is repaired.
