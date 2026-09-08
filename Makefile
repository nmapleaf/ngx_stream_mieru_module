NGINX_VERSION ?= 1.28.0
NGINX_SRC := build/nginx-$(NGINX_VERSION)
NGINX_PREFIX := $(CURDIR)/build/nginx-install
DEPS_PREFIX := $(CURDIR)/build/deps
CORE_SRCS := $(filter-out src/ngx_stream_mieru_module.c src/mieru_egress_ngx.c src/mieru_udp_ngx.c src/mieru_quota_ngx.c,$(wildcard src/*.c))
MIERU_GOLDVEC_UPSTREAM ?= /tmp/mieru
GOLDVEC_MIERU_SRC := build/goldvec-mieru-src
GOLDVEC_EXPORT := tools/goldvec/export_goldvec.go

.PHONY: module vectors test clean

module: $(NGINX_SRC)/configure
	./scripts/fetch-libsodium.sh
	cd $(NGINX_SRC) && ./configure --prefix=$(NGINX_PREFIX) \
	    --with-stream --without-http_rewrite_module \
	    --with-cc-opt=-I$(DEPS_PREFIX)/include \
	    --with-ld-opt="-L$(DEPS_PREFIX)/lib -Wl,-rpath,$(DEPS_PREFIX)/lib" \
	    --add-dynamic-module=$(CURDIR) && \
	    PKG_CONFIG_PATH=$(DEPS_PREFIX)/lib/pkgconfig \
	    LIBRARY_PATH=$(DEPS_PREFIX)/lib \
	    make modules
	cp $(NGINX_SRC)/objs/ngx_stream_mieru_module.so build/

$(NGINX_SRC)/configure:
	./scripts/fetch-nginx.sh

# metadata/low-entropy 的权威实现包含未导出符号。只在 build/ 中复制上游，
# 再注入 goldvec wrapper；绝不修改 /tmp/mieru 或 module cache。
# Requires a Go toolchain and the upstream checkout. Committed fixtures keep
# bare make test independent of Go and of the fixture generation machine.
vectors:
	mkdir -p $(GOLDVEC_MIERU_SRC)
	rsync -a --delete --exclude='.git' $(MIERU_GOLDVEC_UPSTREAM)/ $(GOLDVEC_MIERU_SRC)/
	# 去掉仅用于让源片段避开 tools/goldvec package main 的 build tag。
	sed '1d' $(GOLDVEC_EXPORT) > $(GOLDVEC_MIERU_SRC)/pkg/protocol/export_goldvec.go
	cd tools/goldvec && go run . segment ../../tests/vectors/segment_vectors.c
	cd tools/goldvec && go run . stream ../../tests/vectors/stream_vectors.c
	cd tools/goldvec && go run . packet ../../tests/vectors/packet_vectors.c
	# 完整反向自检：C mux 消费 Go open+client data，输出 open response、
	# server data 和 close；真实 Go client 先写 open/data，再严格回读数据、
	# EOF，并确认完整 wire 已消费且 event loop 无错误。
	$(MAKE) -B -C tests bin/test_mux CORE_SRCS="$(addprefix ../,$(CORE_SRCS))"
	./tests/bin/test_mux --emit-server-wire build/goldvec-server-stream.bin
	cd tools/goldvec && go run . stream-check ../../build/goldvec-server-stream.bin
	$(MAKE) -B -C tests bin/test_packet CORE_SRCS="$(addprefix ../,$(CORE_SRCS))"
	./tests/bin/test_packet --emit-server-packets build/goldvec-server-packets.bin
	cd tools/goldvec && go run . packet-check ../../build/goldvec-server-packets.bin

test:
	$(MAKE) -C tests run CORE_SRCS="$(addprefix ../,$(CORE_SRCS))"

clean:
	rm -rf build
