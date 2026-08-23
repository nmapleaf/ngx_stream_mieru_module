NGINX_VERSION ?= 1.28.0
NGINX_SRC := build/nginx-$(NGINX_VERSION)
NGINX_PREFIX := $(CURDIR)/build/nginx-install
CORE_SRCS := $(filter-out src/ngx_stream_mieru_module.c,$(wildcard src/*.c))

.PHONY: module test clean

module: $(NGINX_SRC)/configure
	cd $(NGINX_SRC) && ./configure --prefix=$(NGINX_PREFIX) \
	    --with-stream --without-http_rewrite_module \
	    --add-dynamic-module=$(CURDIR) && make modules
	cp $(NGINX_SRC)/objs/ngx_stream_mieru_module.so build/

$(NGINX_SRC)/configure:
	./scripts/fetch-nginx.sh

test:
	$(MAKE) -C tests run CORE_SRCS="$(addprefix ../,$(CORE_SRCS))"

clean:
	rm -rf build
