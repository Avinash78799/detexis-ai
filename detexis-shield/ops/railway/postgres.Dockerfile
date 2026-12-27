FROM postgres:16-alpine
CMD ["postgres", "-c", "shared_buffers=32MB", "-c", "max_connections=40", "-c", "max_wal_size=128MB", "-c", "min_wal_size=32MB", "-c", "wal_compression=on"]
