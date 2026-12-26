# Garage

## About Garage

Garage is an S3 provider developed by [deuxfleurs](https://garagehq.deuxfleurs.fr/), designed to be lightweight and highly resilient.

Nextcloud is a [supported client](https://garagehq.deuxfleurs.fr/documentation/connect/apps/#nextcloud).

## About the role

This role installs Garage, creates the buckets, and manages the keys using the API. It also handles minor updates (tested from 2.5 to 2.6).

This role uses two sources of truth:
- Vault for the key secrets
- Garage for the creation of key IDs

## Poly

Plus de détails sur le [poly](https://poly.rezoleo.fr/doku.php?id=private:services:s3).

## Configuration example

The buckets and keys config has to follow the following structure. It should be configured using the
inventory repo.

```yml
garage_buckets:
  - name: "nextcloud"
    quotas:
      maxObjects: null
      maxSize: null

garage_keys:
  - name: "nextcloud"
    buckets:
      - name: "nextcloud"
        access:
          - read
          - write
          - owner
```
