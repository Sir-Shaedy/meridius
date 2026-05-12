#!/usr/bin/env bash
set -Eeuo pipefail

DRY_RUN=false
if [[ "${1:-}" == "--dry-run" ]]; then
	DRY_RUN=true
	shift
fi
DEFENSE_FILE="${1:-defense.json}"
LOCK_DIR="${DEFENSE_FILE}.lock"

if [[ "${DEBUG:-false}" == "true" ]]; then
	set -x
fi

# ---- prerequisite checks ----
missing_deps=()
for dep in jq cast base64 python3 curl; do
	if ! command -v "$dep" &>/dev/null; then
		missing_deps+=("$dep")
	fi
done
if [[ ${#missing_deps[@]} -gt 0 ]]; then
	echo "Missing required dependencies: ${missing_deps[*]}"
	echo "Required: jq, cast (Foundry), base64, python3, curl"
	exit 1
fi

if [[ -f .env ]]; then
	set -a
	. ./.env
	set +a
else
	echo ".env file not found"
	exit 1
fi

check_var() {
	if [[ -z "${!1:-}" ]]; then
		echo "Error: $1 is not set"
		exit 1
	fi
}

for var in PROVIDER_URL RELAY_URL FLASHBOTS_SIGNATURE_PK; do
	check_var "$var"
done

derive_wallet() {
	cast wallet address --private-key "$1"
}

FLASHBOTS_WALLET=$(derive_wallet "$FLASHBOTS_SIGNATURE_PK")

create_flashbots_signature() {
	local payload="$1"
	local private_key="$2"
	local payload_keccak
	local payload_hashed
	local signature
	payload_keccak=$(cast keccak "$payload")
	payload_hashed=$(cast hash-message "$payload_keccak")
	signature=$(cast wallet sign "$payload_hashed" --private-key "$private_key" --no-hash | tr -d '\n')
	echo "$signature"
}

build_transaction() {
	local from_pk="$1"
	local to_address="$2"
	local value="$3"
	local nonce="$4"
	local gas_limit="$5"
	local gas_price="$6"
	local priority_gas_price="$7"
	local data="${8:-}"
	local args=(
		cast mktx --private-key "$from_pk"
		--rpc-url "$PROVIDER_URL"
		"$to_address"
	)
	if [[ -n "$data" ]]; then
		args+=("$data")
	fi
	args+=(
		--value "$value"
		--nonce "$nonce"
		--gas-price "$gas_price"
		--priority-gas-price "$priority_gas_price"
		--gas-limit "$gas_limit"
	)
	"${args[@]}"
}

require_hex() {
	local name="$1"
	local value="$2"
	if [[ ! "$value" =~ ^0x[0-9a-fA-F]*$ ]]; then
		echo "Invalid $name: expected hex string"
		exit 1
	fi
}

require_address() {
	local name="$1"
	local value="$2"
	if [[ ! "$value" =~ ^0x[0-9a-fA-F]{40}$ ]]; then
		echo "Invalid $name: expected 20-byte address"
		exit 1
	fi
}

require_uint() {
	local name="$1"
	local value="$2"
	if [[ ! "$value" =~ ^[0-9]+$ ]]; then
		echo "Invalid $name: expected unsigned integer"
		exit 1
	fi
}

require_env_name() {
	local name="$1"
	local value="$2"
	if [[ ! "$value" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
		echo "Invalid $name: expected environment variable name"
		exit 1
	fi
}

create_bundle() {
	local block_number="$1"
	shift
	local txs=()
	for tx in "$@"; do
		txs+=("\"$tx\"")
	done
	local txs_string
	txs_string=$(
		IFS=,
		echo -n "${txs[*]}"
	)
	echo -n "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_sendBundle\",\"params\":[{\"txs\":[$txs_string],\"blockNumber\":\"$(cast to-hex "$block_number")\",\"minTimestamp\":0}]}"
}

send_bundle() {
	local bundle_json="$1"
	local headers=(-H "Content-Type: application/json")
	if [[ "$RELAY_URL" == *"flashbots.net"* ]]; then
		local flashbots_signature
		flashbots_signature=$(create_flashbots_signature "$bundle_json" "$FLASHBOTS_SIGNATURE_PK")
		headers+=(-H "X-Flashbots-Signature: $FLASHBOTS_WALLET:$flashbots_signature")
	fi
	local response_file
	response_file=$(mktemp)
	local http_code
	http_code=$(curl -s -o "$response_file" -w "%{http_code}" -X POST "${headers[@]}" -d "$(echo -n "$bundle_json")" "$RELAY_URL")
	local curl_exit=$?
	if [[ $curl_exit -ne 0 ]]; then
		echo "send_bundle: curl failed (exit $curl_exit)"
		cat "$response_file" 2>/dev/null || true
		rm -f "$response_file"
		return 1
	fi
	if [[ "$http_code" -lt 200 || "$http_code" -ge 300 ]]; then
		echo "send_bundle: relay returned HTTP $http_code"
		cat "$response_file" 2>/dev/null || true
		rm -f "$response_file"
		return 1
	fi
	rm -f "$response_file"
}

if [[ ! -f "$DEFENSE_FILE" ]]; then
	echo "Waiting for $DEFENSE_FILE ..."
	while [[ ! -f "$DEFENSE_FILE" ]]; do
		sleep 1
	done
fi

if ! mkdir "$LOCK_DIR" 2>/dev/null; then
	echo "Another Meridius bundler instance is already handling $DEFENSE_FILE"
	exit 1
fi
trap 'rmdir "$LOCK_DIR" 2>/dev/null || true' EXIT

jq -e '.transactions and (.transactions | type == "array") and (.transactions | length > 0)' "$DEFENSE_FILE" >/dev/null
echo "DEFENSE MODE ACTIVATED: $DEFENSE_FILE"
OUTBID_MULT=$(jq -r '.outbid_multiplier // 1.5' "$DEFENSE_FILE")
MAX_BLOCKS=$(jq -r '.max_blocks // 3' "$DEFENSE_FILE")
require_uint "max_blocks" "$MAX_BLOCKS"
python3 - <<PY
float("$OUTBID_MULT")
PY

for ((attempt = 1; attempt <= MAX_BLOCKS; attempt++)); do
	GAS_PRICE=$(cast gas-price --rpc-url "$PROVIDER_URL")
	GAS_PRICE=$(python3 - <<PY
print(int($GAS_PRICE * float("$OUTBID_MULT")))
PY
)
	BASE_FEE=$(cast base-fee --rpc-url "$PROVIDER_URL")
	BUFFER_DECREASE=$(((BASE_FEE * 5) / 1000))
	PRIORITY_GAS_PRICE=$((GAS_PRICE - BASE_FEE - BUFFER_DECREASE))
	if [[ "$PRIORITY_GAS_PRICE" -lt 0 ]]; then
		PRIORITY_GAS_PRICE=5000000000
	fi
	BLOCK_NUMBER=$(($(cast block-number --rpc-url "$PROVIDER_URL") + 1))

	declare -A NONCES=()
	declare -a TXS=()
	while IFS= read -r tx_b64; do
		tx_json=$(echo "$tx_b64" | base64 -d)
		signer_env=$(echo "$tx_json" | jq -r '.private_key_env // "VICTIM_PK"')
		require_env_name "private_key_env" "$signer_env"
		check_var "$signer_env"
		signer_pk="${!signer_env}"
		signer_wallet=$(derive_wallet "$signer_pk")
		if [[ -z "${NONCES[$signer_wallet]+x}" ]]; then
			NONCES[$signer_wallet]=$(cast nonce "$signer_wallet" --rpc-url "$PROVIDER_URL")
		fi
		nonce="${NONCES[$signer_wallet]}"
		NONCES[$signer_wallet]=$((nonce + 1))
		to=$(echo "$tx_json" | jq -r '.to')
		value=$(echo "$tx_json" | jq -r '.value // 0')
		gas_limit=$(echo "$tx_json" | jq -r '.gas_limit')
		data=$(echo "$tx_json" | jq -r '.data // ""')
		label=$(echo "$tx_json" | jq -r '.label // "defense"')
		require_address "to" "$to"
		require_uint "value" "$value"
		require_uint "gas_limit" "$gas_limit"
		if [[ -n "$data" ]]; then
			require_hex "data" "$data"
		fi
		echo "Building $label tx to $to"
		TXS+=("$(build_transaction "$signer_pk" "$to" "$value" "$nonce" "$gas_limit" "$GAS_PRICE" "$PRIORITY_GAS_PRICE" "$data")")
	done < <(jq -r '.transactions[] | @base64' "$DEFENSE_FILE")

	BUNDLE_JSON=$(create_bundle "$BLOCK_NUMBER" "${TXS[@]}")
	echo "$BUNDLE_JSON" >bundle.json
	if [[ "$DRY_RUN" == "true" ]]; then
		echo "DRY RUN: bundle not submitted"
	else
		send_bundle "$BUNDLE_JSON"
		echo "Submitted defense bundle attempt $attempt/$MAX_BLOCKS for block $BLOCK_NUMBER"
	fi
	sleep 8
	if [[ ! -f "$DEFENSE_FILE" ]]; then
		echo "$DEFENSE_FILE deleted; stopping"
		exit 0
	fi
done
