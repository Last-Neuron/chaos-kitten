# BoardUI components

Copied from [BoardUI](https://github.com/BoardUI/boardui) (MIT, see `LICENSE`), commit
`8190cb4`: the free starter components only. Like shadcn/ui, BoardUI is source you own,
so these files are edited in place.

Changes from upstream:

- Icons come from `lucide-react` (ISC). Upstream uses Remix Icon, whose newer releases are
  under a licence of their own that is not an open-source one.
- `--color-accent-contrast` is the colour of text and marks on an accent fill, so the accent
  can be near-black in light mode and near-white in dark mode.
- `styles/theme.css` drops the tokens of components that are not here (calendar, maps, chat …),
  and `styles/base.css` keeps only the rules these components need.

The app does not import from here directly, except in `src/components/ui`, which wraps these
components with the dashboard's own props. The brand (colours, severity, fonts) lives in
`src/index.css`.
