#!/usr/bin/env bash
# Убрать из истории авторство служебного аккаунта (первый коммит main).
#
# ВНИМАНИЕ: переписывает историю ветки и требует force-push. Делайте это до того,
# как репозиторий кто-то склонировал, или предупредите соавторов.
#
#   ./scripts/clean_history.sh            # показать, что будет изменено (dry-run)
#   ./scripts/clean_history.sh --apply    # переписать и запушить main
set -euo pipefail

OLD_NAME="${OLD_NAME:-arena-ai-coding-agent[bot]}"
NEW_NAME="${NEW_NAME:-$(git config user.name)}"
NEW_EMAIL="${NEW_EMAIL:-$(git config user.email)}"
BRANCH="${BRANCH:-main}"

if [ -z "$NEW_NAME" ] || [ -z "$NEW_EMAIL" ]; then
  echo "не заданы имя/почта: настройте git config user.name/user.email" >&2
  exit 1
fi

echo "старый автор : $OLD_NAME"
echo "новый автор  : $NEW_NAME <$NEW_EMAIL>"
echo "ветка        : $BRANCH"
echo
echo "коммиты служебного аккаунта:"
git log "$BRANCH" --format='  %h %an <%ae> %s' | grep -F "$OLD_NAME" || echo "  (не найдено)"
echo

if [ "${1:-}" != "--apply" ]; then
  echo "это dry-run. Для применения: $0 --apply"
  exit 0
fi

git fetch --all --tags
git branch "backup/$BRANCH-$(date +%Y%m%d%H%M%S)" "origin/$BRANCH"

export FILTER_BRANCH_SQUELCH_WARNING=1
git filter-branch -f --env-filter '
if [ "$GIT_AUTHOR_NAME" = "'"$OLD_NAME"'" ] || [ "$GIT_COMMITTER_NAME" = "'"$OLD_NAME"'" ]; then
  export GIT_AUTHOR_NAME="'"$NEW_NAME"'"
  export GIT_AUTHOR_EMAIL="'"$NEW_EMAIL"'"
  export GIT_COMMITTER_NAME="'"$NEW_NAME"'"
  export GIT_COMMITTER_EMAIL="'"$NEW_EMAIL"'"
fi
' -- "$BRANCH"

echo
echo "готово. Проверьте: git log $BRANCH --format='%h %an %s' | tail -3"
echo "затем: git push --force-with-lease origin $BRANCH"
echo "и удалите бэкап-тег/ветку, когда убедитесь, что всё в порядке."
