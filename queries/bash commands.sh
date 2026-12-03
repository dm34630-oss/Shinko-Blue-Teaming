tree-sitter --version

tree-sitter query queries/audit-shell.scm scripts/deploy.sh

find . -maxdepth 2 -name '*.sh' -exec tree-sitter query queries/audit-shell.scm {} +
