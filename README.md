# podexit Helm repository

This branch holds nothing but the Helm chart index, which the release workflow
updates on every stable release; the source lives on `main`.

```sh
helm repo add podexit https://ruakij.github.io/podexit
helm repo update
helm install podexit podexit/podexit -n kube-system
```
