#!/usr/bin/env bash
# AppSecGate MCP entrypoint: seed-on-first-run Trivy DB, затем запуск сервера.
#
# Дизайн v1 §5 + IMG-1/B9: rootfs read-only, поэтому seed живёт в образе как
# сжатый архив (/opt/appsecgate/trivy-db-seed/trivy-db.tar.gz), а рабочая БД —
# в writable named volume ($TRIVY_CACHE_DIR). Материализуем только если БД
# ещё нет или образ несёт более новую версию seed (идемпотентно).
# Seed-on-first-run снимает вопрос лицензирования данных: пользователь
# получает БД напрямую от Aqua, а не в составе нашего образа.
#
# Гарантии:
#   - offline: только tar/gzip/sha256sum/flock из base image, сети нет;
#   - integrity: sha256 архива сверяется с .sha256 до распаковки;
#   - version: маркер $CACHE_DIR/.seed-version = sha256 архива; расхождение
#     (только если БД засеяна нами) → пересев; чужая/обновлённая БД без
#     маркера не трогается;
#   - atomicity: распаковка во временный каталог на той же ФС, публикация
#     через mv; частичная распаковка удаляется, БД не публикуется;
#   - concurrency: flock на $CACHE_DIR/.seed.lock защищает параллельные
#     первые старты; повторная проверка внутри lock.
# Ошибки seed — fail-soft (warning в stderr), сервер стартует: Trivy-адаптер
# сам пометит sca_skipped, если БД отсутствует.
set -euo pipefail

CACHE_DIR="${TRIVY_CACHE_DIR:-/home/appsecgate/.cache/trivy}"
SEED_DIR="${APPSECGATE_TRIVY_DB_SEED:-/opt/appsecgate/trivy-db-seed}"

ARCHIVE="${SEED_DIR}/trivy-db.tar.gz"
CHECKSUM="${ARCHIVE}.sha256"
LOCK_FILE="${CACHE_DIR}/.seed.lock"
MARKER="${CACHE_DIR}/.seed-version"

_warn() { echo "appsecgate-entrypoint: trivy db seed: $*" >&2; }

# Нужен ли seed: БД отсутствует, либо наша же засеянная копия устарела
# (маркер есть и отличается от версии seed в образе).
_seed_needed() {
    [ ! -f "${CACHE_DIR}/db/trivy.db" ] && return 0
    [ ! -f "${MARKER}" ] && return 1
    [ ! -f "${SEED_DIR}/seed-version" ] && return 1
    ! cmp -s "${MARKER}" "${SEED_DIR}/seed-version"
}

# Публикация распакованных каталогов: mv внутри одной ФС — атомарный rename.
_publish() {
    local tmp="$1" entry
    for entry in "${tmp}"/*; do
        [ -e "${entry}" ] || continue
        rm -rf "${CACHE_DIR}/${entry##*/}"
        mv "${entry}" "${CACHE_DIR}/"
    done
}

_materialize_from_archive() {
    mkdir -p "${CACHE_DIR}"
    # flock защищает параллельные первые старты нескольких контейнеров
    # на одном named volume.
    exec 9>"${LOCK_FILE}"
    flock 9
    # Повторная проверка внутри lock: соседний старт мог уже засеять БД.
    _seed_needed || { flock -u 9; return 0; }

    if ! (cd "${SEED_DIR}" && sha256sum -c "${CHECKSUM##*/}" >/dev/null 2>&1); then
        _warn "checksum mismatch for ${ARCHIVE}; skipping seed"
        flock -u 9
        return 1
    fi

    local tmp
    tmp="$(mktemp -d "${CACHE_DIR}/.seed-extract.XXXXXX")"
    if ! tar -xzf "${ARCHIVE}" -C "${tmp}"; then
        _warn "extraction failed; cleaning partial state"
        rm -rf "${tmp}"
        flock -u 9
        return 1
    fi
    if [ ! -f "${tmp}/db/trivy.db" ]; then
        _warn "archive has no db/trivy.db; cleaning partial state"
        rm -rf "${tmp}"
        flock -u 9
        return 1
    fi
    _publish "${tmp}"
    rm -rf "${tmp}"
    cp "${SEED_DIR}/seed-version" "${MARKER}" 2>/dev/null || true
    flock -u 9
}

# Legacy-формат: распакованный seed-каталог (хостовые установки/старые образы).
_copy_from_legacy_dir() {
    mkdir -p "${CACHE_DIR}"
    cp -a "${SEED_DIR}/." "${CACHE_DIR}/"
}

if _seed_needed; then
    if [ -f "${ARCHIVE}" ] && [ -f "${CHECKSUM}" ]; then
        _materialize_from_archive || true
    elif [ -d "${SEED_DIR}/db" ]; then
        _copy_from_legacy_dir || _warn "legacy seed copy failed"
    fi
fi

exec "$@"
