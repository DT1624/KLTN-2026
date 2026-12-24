# VNU-Trust — lệnh thường dùng. Gõ `make` để xem danh sách.
.DEFAULT_GOAL := help
SH := ./scripts
NPM_CACHE ?= /tmp/vnu-trust-npm-cache

.PHONY: help install build up down restart status \
        db db-shell test test-all test-quick test-step test-list hooks mut mut-all clean clean-all sync-env deploy-check deploy-simulate deploy-contract deploy-upgrade chain-probe local-account local-faucet gas-tap-fund chain-which dev-chain-publish dev-chain-seed

help: ## Danh sách lệnh
	@grep -hE '^[a-z%-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  \033[36mmake %-15s\033[0m %s\n", $$1, $$2}'

install: ## Cài phụ thuộc: giao diện, gói kiểm thử (tests/, tests/e2e-ui/) và module Go
	cd frontend && npm ci --cache $(NPM_CACHE)
	cd tests && npm ci --cache $(NPM_CACHE)
	cd tests/e2e-ui && npm ci --cache $(NPM_CACHE)
	cd backend-go && go mod download

build: ## Build backend Go và giao diện (kiểm tra biên dịch được)
	cd backend-go && go build -o bin/server ./cmd/server
	cd frontend && npm run build

up: ## Bật cả hệ thống: Postgres + backend Go + giao diện
	@DB_NAME=$(LOCAL_DB) $(SH)/dev.sh up all

down: ## Tắt mọi thành phần (giữ volume dữ liệu)
	@$(SH)/dev.sh down all

restart: ## Tắt rồi bật lại toàn bộ (nạp lại .env)
	@DB_NAME=$(LOCAL_DB) $(SH)/dev.sh restart all

status: ## Xem thành phần nào đang chạy
	@$(SH)/dev.sh status

logs-%: ## Theo dõi log: make logs-go | logs-ui
	@$(SH)/dev.sh logs $*

db: ## Chỉ bật Postgres
	@$(SH)/dev.sh up db

db-shell: ## Mở psql vào CSDL local của nhánh hiện hành (main: vnu_trust, dev: vnu_trust_dev)
	docker exec -it vnu_trust_postgres psql -U vnu_trust $(LOCAL_DB)

test: ## Chạy đúng bộ kiểm thử liên quan tệp đã đổi (tests/impact.map); không khớp luật nào thì --quick. Dùng hằng ngày
	@$(SH)/test.sh --changed

test-all: ## Đầy đủ như CI: static + unit + repo + api + e2e trình duyệt (~35'), CSDL + cổng riêng, xong tự dọn
	@$(SH)/test.sh --all

test-quick: ## Chỉ phần tĩnh + unit + repo (Move, Go, TS, ABI, deploy.sh giả) — không cần CSDL, không build
	@$(SH)/test.sh --quick

test-step: ## Chọn bộ: make test-step S=api/contract | S=unit | S=api (tầng/bộ, tầng; `api` = cả tầng api). Bước cũ: S=step:api, S=chain, S=service… ; xem `make test-list`
	@$(SH)/test.sh --only $(S)

test-list: ## Liệt kê mọi bộ kiểm thử (tầng, tên, profile, tệp) mà test.sh sẽ nhặt
	@$(SH)/test.sh --list --all

mut: ## Đột biến LÕI chỉ cho tệp đã đổi (so với nhánh gốc; tests/mutation/core.py --files). Chọn loại: make mut K=ts
	@base=$$(git merge-base HEAD @{upstream} 2>/dev/null || git merge-base HEAD origin/dev 2>/dev/null || git merge-base HEAD dev 2>/dev/null || echo HEAD); \
	files=$$( { git diff --name-only $$base --; git ls-files -o --exclude-standard --full-name; } | sort -u ); \
	python3 tests/mutation/core.py --files "$$files" $(if $(K),--kind $(K))

mut-all: ## Đột biến LÕI toàn bộ (tuần tự, cần Postgres + aptos). Chọn loại: make mut-all K=go
	@python3 tests/mutation/core.py --all $(if $(K),--kind $(K))

hooks: ## Cài hook pre-push (static + unit trước khi đẩy) vào .git; không commit
	@$(SH)/test.sh --install-hooks

clean: ## Dừng hết, xoá log/tệp tạm/build (giữ dữ liệu, image, node_modules)
	@$(SH)/clean.sh

clean-all: ## Như clean + xoá volume dữ liệu và node_modules (có hỏi)
	@$(SH)/clean.sh --all

# ---- Chuỗi: MỌI lệnh make dưới đây chỉ dành cho MÔI TRƯỜNG LOCAL ----
# Gói local: địa chỉ ở chain.local.env (không commit), khoá ở $(LOCAL_DIR)/key.hex.
# Luồng PRODUCTION không đi qua make: gọi thẳng ./scripts/deploy.sh <lệnh> (đọc chain.env,
# rồi sync-chain-env.sh cập nhật các .env.example và kiểm deploy/render.yaml; KHÔNG đụng .env local).
LOCAL_DIR   ?= $(HOME)/.vnu-trust-local
# Tệp thông số chuỗi cho các lệnh local. Thứ tự chọn: LOCAL_CHAIN (đặt tay) > CHAIN_ENV=<tệp> >
# chain.dev.env (khi nhánh git là dev VÀ tệp có CONTRACT_ADDRESS hợp lệ) > chain.local.env.
# chain.dev.env chỉ tồn tại trên nhánh dev nên ở main tự rơi về chain.local.env.
DEV_CHAIN   ?= $(CURDIR)/chain.dev.env
GIT_BRANCH  := $(shell git rev-parse --abbrev-ref HEAD 2>/dev/null)
DEV_ADDR_OK := $(shell grep -qE '^CONTRACT_ADDRESS=0x[0-9a-fA-F]{1,64}[[:space:]]*$$' $(DEV_CHAIN) 2>/dev/null && echo 1)
ifneq ($(origin LOCAL_CHAIN),undefined)
CHAIN_PICK := LOCAL_CHAIN đặt tay
else ifneq ($(origin CHAIN_ENV),undefined)
LOCAL_CHAIN := $(abspath $(CHAIN_ENV))
CHAIN_PICK := CHAIN_ENV đặt tay
else ifeq ($(GIT_BRANCH)/$(DEV_ADDR_OK),dev/1)
LOCAL_CHAIN := $(DEV_CHAIN)
CHAIN_PICK := nhánh dev + chain.dev.env có địa chỉ
else
LOCAL_CHAIN := $(CURDIR)/chain.local.env
CHAIN_PICK := mặc định (nhánh $(GIT_BRANCH))
endif
# CSDL local theo tệp chuỗi đã chọn (chain.dev.env: LOCAL_DB_NAME; không khai = vnu_trust).
LOCAL_DB := $(or $(shell grep -sE '^LOCAL_DB_NAME=[a-z0-9_]+[[:space:]]*$$' $(LOCAL_CHAIN) | tail -1 | cut -d= -f2 | tr -d ' \r'),vnu_trust)
LOCAL_DEPLOY = CHAIN_ENV_FILE=$(LOCAL_CHAIN) VNU_KEY_DIR=$(LOCAL_DIR) $(SH)/deploy.sh
LOCAL_ADDR   = $$(cat $(LOCAL_DIR)/address.txt)
LOCAL_NODE   = $$(grep -E '^CHAIN_FULLNODE=' $(LOCAL_CHAIN) | cut -d= -f2-)
LOCAL_FAUCET = $$(grep -E '^CHAIN_FAUCET=' $(LOCAL_CHAIN) | cut -d= -f2-)

sync-env: ## [local] Đẩy tệp chuỗi (dev: chain.dev.env nếu có địa chỉ, ngược lại chain.local.env; ép bằng CHAIN_ENV=) sang .env
	@echo "sync-env: nguồn = $(LOCAL_CHAIN)  [$(CHAIN_PICK)]"
	@$(SH)/sync-local-env.sh $(LOCAL_CHAIN)

chain-which: ## [local] Cho biết sync-env/chain-probe/deploy-* đang dùng tệp chuỗi nào, vì sao
	@echo "Nhánh git : $(GIT_BRANCH)"
	@echo "Tệp chuỗi : $(LOCAL_CHAIN)  [$(CHAIN_PICK)]"
	@echo "Gói       : $$(grep -E '^CONTRACT_ADDRESS=' $(LOCAL_CHAIN) | cut -d= -f2-)"
	@echo "CSDL      : $(LOCAL_DB)"

dev-chain-publish: ## [dev] Gói riêng cho nhánh dev: mô phỏng publish rồi DỪNG; CONFIRM=1 mới publish thật + ghi chain.dev.env
	@LOCAL_DIR=$(LOCAL_DIR) DEV_CHAIN=$(DEV_CHAIN) CONFIRM=$(CONFIRM) bash $(SH)/dev-chain-publish.sh

dev-chain-seed: ## [dev] Dữ liệu thử trên gói dev: mặc định chỉ in kế hoạch + mô phỏng; thêm GO=1 để gửi thật
	@cd frontend && CHAIN_ENV=$(DEV_CHAIN) LIVE_HOME=$(HOME)/.vnu-trust-dev ROOT_KEY_FILE=$(LOCAL_DIR)/key.hex \
	  ../tests/node_modules/.bin/tsx ../scripts/dev-chain-seed.mjs $(if $(GO),--go,)

local-account: ## [local] Địa chỉ, số dư ví local và địa chỉ gói local
	@echo "Ví local : $(LOCAL_ADDR)  (khoá: $(LOCAL_DIR)/key.hex)"
	@echo "Số dư    : $$(curl -fsS $(LOCAL_NODE)/accounts/$(LOCAL_ADDR)/balance/0x1::aptos_coin::AptosCoin | awk '{printf "%.4f APT", $$1/1e8}')"
	@echo "Gói local: $$(grep -E '^CONTRACT_ADDRESS=' $(LOCAL_CHAIN) | cut -d= -f2-)"

# Aptos testnet không có faucet API (chỉ trang web): khi CHAIN_FAUCET rỗng chỉ in hướng dẫn, không gọi mạng.
local-faucet: ## [local] Xin faucet cho ví local (Aptos testnet không có API: in hướng dẫn)
	@if [ -z "$(LOCAL_FAUCET)" ]; then \
	  echo "Aptos testnet không có faucet API. Nạp APT cho ví local $(LOCAL_ADDR) bằng trang faucet web (aptos.dev/network/faucet) hoặc chuyển từ ví khác."; \
	else \
	  curl -sS --max-time 60 -w '  HTTP=%{http_code}\n' -X POST "$(LOCAL_FAUCET)/mint?amount=1000000000&address=$(LOCAL_ADDR)"; \
	fi

gas-tap-fund: ## [dev] Nạp APT cho ví vòi gas: KEY_FILE=<tệp khoá 600> TO=<địa chỉ vòi> AMOUNT_APT=<số> [GO=1]; mặc định chỉ mô phỏng
	@node scripts/gas-tap-fund.mjs --env $(DEV_CHAIN) --key-file "$(KEY_FILE)" --to "$(TO)" --amount-apt "$(AMOUNT_APT)" $(if $(GO),--go,)

chain-probe: ## [local] Mô phỏng giao dịch với gói local trên fullnode thật (không ghi lên chuỗi)
	CONTRACT_ADDRESS=$$(grep -E '^CONTRACT_ADDRESS=' $(LOCAL_CHAIN) | cut -d= -f2-) node frontend/tools/chain-probe.mjs

deploy-check: ## [local] Kiểm điều kiện publish gói local (không gửi gì)
	@$(LOCAL_DEPLOY) check --key-file $(LOCAL_DIR)/key.hex

deploy-simulate: ## [local] Biên dịch + test thử publish gói local (không gửi gì)
	@$(LOCAL_DEPLOY) simulate publish --key-file $(LOCAL_DIR)/key.hex

deploy-contract: ## [local] Publish gói local MỚI (hiện vật công khai), ghi chain.local.env rồi sync-env
	@$(LOCAL_DEPLOY) publish --key-file $(LOCAL_DIR)/key.hex
	@$(SH)/sync-local-env.sh $(LOCAL_CHAIN)

deploy-upgrade: ## [local] Nâng cấp gói local (CONTRACT_ADDRESS trong chain.local.env)
	@$(LOCAL_DEPLOY) upgrade --key-file $(LOCAL_DIR)/key.hex
