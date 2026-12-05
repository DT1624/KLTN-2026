# VNU-Trust — lệnh thường dùng. Gõ `make` để xem danh sách.
.DEFAULT_GOAL := help
SH := ./scripts
NPM_CACHE ?= /tmp/vnu-trust-npm-cache

.PHONY: help install build up down restart status \
        db db-shell test test-quick test-step clean clean-all sync-env deploy-check deploy-simulate deploy-contract deploy-upgrade chain-probe local-account local-faucet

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
	@$(SH)/dev.sh up all

down: ## Tắt mọi thành phần (giữ volume dữ liệu)
	@$(SH)/dev.sh down all

restart: ## Tắt rồi bật lại toàn bộ (nạp lại .env)
	@$(SH)/dev.sh restart all

status: ## Xem thành phần nào đang chạy
	@$(SH)/dev.sh status

logs-%: ## Theo dõi log: make logs-go | logs-ui
	@$(SH)/dev.sh logs $*

db: ## Chỉ bật Postgres
	@$(SH)/dev.sh up db

db-shell: ## Mở psql vào CSDL dev
	docker exec -it vnu_trust_postgres psql -U vnu_trust vnu_trust

test: ## Toàn bộ kiểm thử trên CSDL + cổng riêng, xong tự dọn
	@$(SH)/test.sh

test-quick: ## Chỉ kiểm thử tĩnh (Move, ABI, typecheck, go test) — không cần CSDL
	@$(SH)/test.sh --quick

test-step: ## Chỉ các bước chọn: make test-step S=api,chain (contract service frontend deploy api chain, hoặc 1–6)
	@$(SH)/test.sh --only $(S)

clean: ## Dừng hết, xoá log/tệp tạm/build (giữ dữ liệu, image, node_modules)
	@$(SH)/clean.sh

clean-all: ## Như clean + xoá volume dữ liệu và node_modules (có hỏi)
	@$(SH)/clean.sh --all

# ---- Chuỗi: MỌI lệnh make dưới đây chỉ dành cho MÔI TRƯỜNG LOCAL ----
# Gói local: địa chỉ ở chain.local.env (không commit), khoá ở $(LOCAL_DIR)/key.hex.
# Luồng PRODUCTION không đi qua make: gọi thẳng ./scripts/deploy.sh <lệnh> (đọc chain.env,
# rồi sync-chain-env.sh cập nhật các .env.example và kiểm deploy/render.yaml; KHÔNG đụng .env local).
LOCAL_DIR   ?= $(HOME)/.vnu-trust-local
LOCAL_CHAIN ?= $(CURDIR)/chain.local.env
LOCAL_DEPLOY = CHAIN_ENV_FILE=$(LOCAL_CHAIN) VNU_KEY_DIR=$(LOCAL_DIR) $(SH)/deploy.sh
LOCAL_ADDR   = $$(cat $(LOCAL_DIR)/address.txt)
LOCAL_NODE   = $$(grep -E '^CHAIN_FULLNODE=' $(LOCAL_CHAIN) | cut -d= -f2-)
LOCAL_FAUCET = $$(grep -E '^CHAIN_FAUCET=' $(LOCAL_CHAIN) | cut -d= -f2-)

sync-env: ## [local] Đẩy chain.local.env sang hai tệp .env (backend-go, frontend) (không đụng .env.example)
	@$(SH)/sync-local-env.sh $(LOCAL_CHAIN)

local-account: ## [local] Địa chỉ, số dư ví local và địa chỉ gói local
	@echo "Ví local : $(LOCAL_ADDR)  (khoá: $(LOCAL_DIR)/key.hex)"
	@echo "Số dư    : $$(curl -fsS $(LOCAL_NODE)/accounts/$(LOCAL_ADDR)/balance/0x1::aptos_coin::AptosCoin | awk '{printf "%.4f MOVE", $$1/1e8}')"
	@echo "Gói local: $$(grep -E '^CONTRACT_ADDRESS=' $(LOCAL_CHAIN) | cut -d= -f2-)"

local-faucet: ## [local] Xin faucet 10 MOVE cho ví local (testnet)
	@curl -sS --max-time 60 -w '  HTTP=%{http_code}\n' -X POST "$(LOCAL_FAUCET)/mint?amount=1000000000&address=$(LOCAL_ADDR)"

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
