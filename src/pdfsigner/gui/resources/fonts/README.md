# Bundled fonts

This directory contains static TrueType fonts from the IBM Plex family,
licensed under the SIL Open Font License 1.1 (see `OFL.txt`).

| File | Family / weight | Source |
| --- | --- | --- |
| `IBMPlexSans-Regular.ttf` | IBM Plex Sans Regular (400) | https://raw.githubusercontent.com/IBM/plex/master/packages/plex-sans/fonts/complete/ttf/IBMPlexSans-Regular.ttf |
| `IBMPlexSans-Medium.ttf` | IBM Plex Sans Medium (500) | https://raw.githubusercontent.com/IBM/plex/master/packages/plex-sans/fonts/complete/ttf/IBMPlexSans-Medium.ttf |
| `IBMPlexSans-SemiBold.ttf` | IBM Plex Sans SemiBold (600) | https://raw.githubusercontent.com/IBM/plex/master/packages/plex-sans/fonts/complete/ttf/IBMPlexSans-SemiBold.ttf |
| `IBMPlexSerif-SemiBold.ttf` | IBM Plex Serif SemiBold (600) | https://raw.githubusercontent.com/google/fonts/main/ofl/ibmplexserif/IBMPlexSerif-SemiBold.ttf |
| `IBMPlexMono-Regular.ttf` | IBM Plex Mono Regular (400) | https://raw.githubusercontent.com/google/fonts/main/ofl/ibmplexmono/IBMPlexMono-Regular.ttf |
| `OFL.txt` | SIL Open Font License 1.1 | https://raw.githubusercontent.com/google/fonts/main/ofl/ibmplexsans/OFL.txt |

The fonts are loaded at runtime with `QFontDatabase.addApplicationFont` from
`pdfsigner.gui.theme.load_fonts()`.
