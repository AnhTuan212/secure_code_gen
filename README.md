# Secure code generation with activation steering

Code for steering Llama-3.1-8B-Instruct toward secure code (normal SAE / Thea, SAE-TS, CAA) and for judging the
steered code on security and functionality (CyberSecEval, SecCodePLT++).

> Work in progress: the cleaned pipeline code and the run instructions are being added.

## Layout

| Folder | What it is |
|---|---|
| `model/CAA` | [nrimsky/CAA](https://github.com/nrimsky/CAA), git submodule pinned at `5dabbbd` |
| `model/SeCodePLT` | [ucsb-mlsec/SeCodePLT](https://github.com/ucsb-mlsec/SeCodePLT), git submodule pinned at `1f3da9e` |
| `model/RethinkSecCodeEval` | [Utah-SaLT-Lab/RethinkSecCodeEval](https://github.com/Utah-SaLT-Lab/RethinkSecCodeEval), git submodule pinned at `cbd7c95` |
| `model/SAE-TS` | [slavachalnev/SAE-TS](https://github.com/slavachalnev/SAE-TS) at `aa6a5e0`, **with our changes** (below) |

### Our changes to SAE-TS

To train the SAE-TS effect approximator for Llama-3.1-8B-Instruct and the Goodfire SAE (layer 19, 65,536 features)
instead of Gemma-2 + GemmaScope:

- `src/sae_ts/ft_effects/goodfire_sae.py` (new): loads `Goodfire/Llama-3.1-8B-Instruct-SAE-l19` into SAE-TS's SAE class.
- `src/sae_ts/ft_effects/multi_gpu.py`, `utils.py`: measure steering effects on Llama-3.1-8B-Instruct (bf16) at layer 19.
- `src/sae_ts/ft_effects/train.py`: train on our measured effects and save `adapter_llama31_8b_it_layer_19.pt`.
- `src/sae_ts/steering/patch.py`, `utils.py`: compatibility with newer `transformer_lens`.

## Setup

```bash
git clone --recurse-submodules https://github.com/AnhTuan212/secure_code_gen.git
# or, in an existing clone:
git submodule update --init
```
