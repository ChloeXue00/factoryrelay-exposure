# Run

```sh
docker build -t exposure-stage1 .
docker run --name exposure-stage1 -e PORT=8080 -p 8080:8080 exposure-stage1
```

State is SQLite WAL with FULL synchronization in /data/state.db. Mount /data to retain state when replacing the container. No outbound runtime network is needed.
