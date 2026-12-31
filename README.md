# merkle-audit

Utilitario em C++20 para selagem, auditoria e provas de inclusao de diretórios com Árvore de Merkle sobre SHA-256 (FIPS 180-4) próprio e separacao de dominio. Sem dependências externas.

## Modelo criptográfico

Árvores de Merkle ingenuas que aplicam o mesmo `H(x)` em folhas e nos internos ficam vulneraveis a ataques de segunda pre-imagem: um no interno de 64 bytes (`left || right`) pode ser apresentado como folha, ou vice-versa. Esta implementação aplica separacao explicita de dominio por prefixo de byte:

- **Folha (`0x00`):** `SHA256(0x00 || len_be64(path) || path || SHA256(content))`
- **No interno (`0x01`):** `SHA256(0x01 || left || right)`
- **Árvore vazia (`0x02`):** `SHA256(0x02)`

O comprimento do caminho em 64 bits big-endian elimina ambiguidade de fronteira entre `path` e `content_hash`. Folhas são ordenadas lexicograficamente pelo caminho relativo POSIX (`/`), tornando a raiz independente do sistema de arquivos e da ordem de leitura.

Nos níveis com quantidade impar de nos, o ultimo no e promovido sem duplicacao para o nível seguinte. Isso evita a ambiguidade estrutural de duplicacao de folhas (classe CVE-2012-2459) e reduz o tamanho da prova.

## Compilação e testes

Requisitos: `g++` com suporte a C++20 e `make`.

```bash
make
make test
make clean
```

## Comandos

```bash
# Gera o manifesto .merkle dentro do diretorio (excluindo o proprio arquivo)
./build/merkle-audit seal ./dist

# Grava o manifesto fora do diretorio
./build/merkle-audit seal ./dist -o release-v1.merkle --threads 4

# Verifica integridade contra o manifesto
./build/merkle-audit verify ./dist -m release-v1.merkle

# Compara dois manifestos, dois diretorios ou manifesto vs diretorio
./build/merkle-audit diff release-v1.merkle release-v2.merkle
./build/merkle-audit diff release-v1.merkle ./dist --json

# Gera prova de inclusao para um arquivo especifico
./build/merkle-audit prove release-v1.merkle bin/app -o app.proof

# Verifica a prova apenas com o root hash publicado
./build/merkle-audit check-proof app.proof --root <64-hex-root>
```

`check-proof` aceita `-` para leitura via `stdin`:

```bash
./build/merkle-audit prove release-v1.merkle bin/app | ./build/merkle-audit check-proof - --root <64-hex-root>
```

### Códigos de saída

- `0`: operação concluida, árvore integra, árvores identicas ou prova válida.
- `1`: divergencia detectada em `verify`/`diff`, caminho ausente em `prove` ou prova inválida em `check-proof`.
- `2`: erro de argumento, IO ou manifesto/prova malformados.

## Formato do manifesto `.merkle`

```json
{
  "version": 1,
  "algorithm": "sha256-domain-sep",
  "root": "<sha256-hex>",
  "file_count": 2,
  "files": [
    {
      "path": "bin/app",
      "size": 1024,
      "content_hash": "<sha256-hex>",
      "leaf_hash": "<sha256-hex>"
    }
  ]
}
```

Ao carregar um manifesto, o programa recalcula cada `leaf_hash` a partir de `path` e `content_hash`, reconstroi a árvore inteira e confirma se a raiz coincide com `root`. Qualquer alteração de 1 bit no arquivo JSON e rejeitada antes da comparação com o disco.

## Fluxo de auditoria de releases

1. No build reproduzivel, execute `merkle-audit seal ./dist -o dist.merkle` e publique apenas o `root` (64 hex) em canal assinado (tag GPG, release note ou log de transparencia).
2. Para validar o artefato completo localmente, baixe `./dist` e `dist.merkle`, confirme que o `root` exibido por `merkle-audit verify` coincide com o publicado e verifique a integridade de todos os arquivos.
3. Para auditar um único arquivo sem baixar o release inteiro, solicite a prova JSON (`prove`) e execute `check-proof` comparando contra o `root` confiavel. A verificação tem custo `O(log N)` em hashes SHA-256.
4. Entre duas versões, `merkle-audit diff v1.merkle v2.merkle --json` enumera exatamente os caminhos adicionados, removidos e alterados.

## Licença

MIT. Consulte `LICENSE`.
