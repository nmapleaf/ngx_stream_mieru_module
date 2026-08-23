module goldvec

go 1.20

require (
	github.com/enfein/mieru/v3 v3.36.0
	golang.org/x/crypto v0.33.0
)

// go.mod 位于 tools/goldvec，两级上溯后才是仓库根目录的 build/。
replace github.com/enfein/mieru/v3 => ../../build/goldvec-mieru-src

require (
	github.com/google/btree v1.1.3 // indirect
	golang.org/x/sys v0.30.0 // indirect
	google.golang.org/protobuf v1.34.2 // indirect
)
