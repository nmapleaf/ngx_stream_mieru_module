NGINX_VERSION ?= 1.28.0
NGINX_SRC := build/nginx-$(NGINX_VERSION)
NGINX_PREFIX := $(CURDIR)/build/nginx-install
DEPS_PREFIX := $(CURDIR)/build/deps
CORE_SRCS := $(filter-out src/ngx_stream_mieru_module.c,$(wildcard src/*.c))

.PHONY: module test clean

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

test:
	$(MAKE) -C tests run CORE_SRCS="$(addprefix ../,$(CORE_SRCS))"

clean:
	rm -rf build
