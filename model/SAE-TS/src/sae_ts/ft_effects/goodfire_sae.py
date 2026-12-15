"""Load the Goodfire Llama-3.1-8B l19 SAE into SAE-TS's existing JumpReLUSAE.

Goodfire ships a standard *ReLU* SAE state-dict, not GemmaScope's JumpReLU .npz.
A JumpReLU SAE with threshold=0 IS a ReLU SAE, so we pour Goodfire's weights into
the existing JumpReLUSAE (steering/sae.py) -- then get_sae/gen/get_feature_acts/
get_scale/train.py all work UNCHANGED. Any input scaling / pre-bias Goodfire used
is folded into (W_enc, b_enc) and out of the decoder, so encode stays byte-identical
to JumpReLUSAE's and W_dec/decode live in RAW residual space.

The SAE is kept in fp32 on purpose: get_feature_acts casts activations to fp32
before encode (utils.py), exactly like the GemmaScope path -- an fp16 SAE would
give fp32 @ fp16 and crash.

VERIFY FIRST with `verify(model)`: it sweeps PRE_BIAS x INPUT_SCALE and prints
FVU + L0 for each. Pick the row with FVU ~0.05-0.2 AND an L0 matching Goodfire's
model card, then set the module constants (or pass pre_bias=/input_scale=).
"""
import math

import torch
from ..steering.sae import JumpReLUSAE

REPO = "Goodfire/Llama-3.1-8B-Instruct-SAE-l19"
D_MODEL = 4096            # Llama-3.1-8B hidden size
EXPECTED_D_SAE = 65536    # Goodfire l19 width -- catches a wrong-file load (issue #1)
PRE_BIAS = False          # True -> Goodfire subtracts the decoder bias before the encoder
INPUT_SCALE = 1.0         # Goodfire's fixed input scaling, if any
MAX_FVU = 0.55            # preflight aborts above this. Goodfire l19 baseline is ~0.42 (BOS dropped);
                          # 0.5 was GemmaScope-calibrated and too tight for this SAE.


def _find(sd, *needles):
    for k in sd:
        if all(n in k.lower() for n in needles):
            return k
    return None


@torch.no_grad()
def get_goodfire_sae(device="cpu", repo=REPO, filename=None,
                     pre_bias=PRE_BIAS, input_scale=INPUT_SCALE, verbose=True):
    from huggingface_hub import hf_hub_download, list_repo_files
    if filename is None:
        fs = [f for f in list_repo_files(repo)
              if f.endswith((".safetensors", ".pt", ".pth", ".bin"))]
        if len(fs) != 1:                          # never silently grab fs[0] (wrong layer/width)
            raise ValueError(f"{repo} has {len(fs)} weight files {fs}; pass filename= explicitly.")
        filename = fs[0]
    p = hf_hub_download(repo, filename)
    if p.endswith(".safetensors"):
        from safetensors.torch import load_file
        sd = load_file(p)
    else:
        sd = torch.load(p, map_location="cpu")
        sd = sd.get("state_dict", sd) if isinstance(sd, dict) else sd

    ew = _find(sd, "enc", "weight") or _find(sd, "w_enc")
    dw = _find(sd, "dec", "weight") or _find(sd, "w_dec")
    eb = _find(sd, "enc", "bias") or _find(sd, "b_enc")
    db = _find(sd, "dec", "bias") or _find(sd, "b_dec")
    if not ew or not dw:
        raise KeyError(f"encoder/decoder weights not found. keys: {list(sd)}")
    if verbose:
        print(f"[goodfire] keys: enc_w={ew} dec_w={dw} enc_b={eb} dec_b={db}")

    W_enc0 = sd[ew].float()
    W_enc0 = W_enc0 if W_enc0.shape[0] == D_MODEL else W_enc0.t().contiguous()   # (d_model, d_sae)
    d_sae = W_enc0.shape[1]
    W_dec = sd[dw].float()
    W_dec = W_dec if W_dec.shape == (d_sae, D_MODEL) else W_dec.t().contiguous()  # (d_sae, d_model)
    b_enc = sd[eb].float() if eb else torch.zeros(d_sae)
    b_dec = sd[db].float() if db else torch.zeros(D_MODEL)

    # Convention: Goodfire operates on x_scaled = input_scale * x, and (if pre_bias) subtracts
    # b_dec IN THAT SCALED SPACE. Fold scale + pre-bias into (W_enc, b_enc) so encode(x)
    # reproduces Goodfire's features from the RAW residual, and divide the decoder so
    # decode()/W_dec live in raw space too. For input_scale=1 this is a no-op.
    if pre_bias:
        b_enc = b_enc - b_dec @ W_enc0            # scaled-space subtraction -> UNSCALED W_enc0
    W_enc = input_scale * W_enc0
    W_dec = W_dec / input_scale
    b_dec = b_dec / input_scale

    sae = JumpReLUSAE(D_MODEL, d_sae)
    sae.W_enc.data, sae.b_enc.data = W_enc, b_enc
    sae.W_dec.data, sae.b_dec.data = W_dec, b_dec
    sae.threshold.data = torch.zeros(d_sae)       # threshold 0  ==  plain ReLU

    # hard safety nets: .data assignment does NOT check shapes, so verify AFTER (issue #4)
    assert sae.W_enc.shape == (D_MODEL, d_sae), f"bad W_enc {tuple(sae.W_enc.shape)}"
    assert sae.W_dec.shape == (d_sae, D_MODEL), f"bad W_dec {tuple(sae.W_dec.shape)}"
    if d_sae != EXPECTED_D_SAE:
        raise ValueError(f"d_sae={d_sae} != EXPECTED_D_SAE={EXPECTED_D_SAE} -- wrong file? "
                         "(set EXPECTED_D_SAE if Goodfire's width really differs)")
    if verbose and torch.allclose(sae.W_enc, sae.W_dec.t(), atol=1e-6):   # tied weights? (issue #5)
        print("[goodfire][warn] W_enc == W_dec.T -- tied weights or a wrong key match?")
    if verbose:
        print(f"[goodfire] {repo}/{filename}: d_model={D_MODEL} d_sae={d_sae} "
              f"pre_bias={pre_bias} input_scale={input_scale}")
    return sae.to(device).eval()


@torch.no_grad()
def fvu(model, sae, tokens, layer):
    """Fraction of variance unexplained for `sae` on one token batch, BOS dropped.
    Goodfire l19 reconstructs to ~0.42; a wrong encode convention/layer gives >=0.8.
    BOS (position 0) MUST be excluded -- its residual norm is ~30x a normal token
    (532 vs ~17 on Llama-3.1-8B l19), which alone pushes FVU from 0.42 to 0.84."""
    hp = f"blocks.{layer}.hook_resid_post"
    _, c = model.run_with_cache(tokens, names_filter=hp, stop_at_layer=layer + 1)
    x = c[hp][:, 1:].reshape(-1, sae.W_enc.shape[0]).float()      # drop BOS (pos 0)
    return (((x - sae.decode(sae.encode(x))) ** 2).sum()
            / ((x - x.mean(0)) ** 2).sum()).item()


@torch.no_grad()
def verify(model, device="cuda", n_batches=8, batch_size=8, max_length=64):
    """Sweep PRE_BIAS x INPUT_SCALE and report reconstruction FVU + L0 so you can
    pick the encode convention empirically. Good: FVU ~0.05-0.2 AND L0 near
    Goodfire's published value. FVU ~1 means the weights/convention are wrong
    (the SAE is just predicting the mean)."""
    import transformer_lens.utils as tutils
    from datasets import load_dataset
    from torch.utils.data import DataLoader
    from .utils import HP, LAYER

    data = load_dataset("NeelNanda/c4-code-20k", split="train")
    tok = tutils.tokenize_and_concatenate(data, model.tokenizer, max_length=max_length).shuffle(0)
    loader = DataLoader(tok, batch_size=batch_size)
    batches = []
    for i, b in enumerate(loader):
        batches.append(b["tokens"].to(device))
        if i + 1 >= n_batches:
            break
    print(f"[verify] layer {LAYER}, {len(batches)}x{batch_size}x{max_length} tokens")
    for pre_bias in (False, True):
        for scale in (1.0, math.sqrt(D_MODEL)):
            sae = get_goodfire_sae(device, pre_bias=pre_bias, input_scale=scale, verbose=False)
            fvu, l0 = [], []
            for toks in batches:
                _, c = model.run_with_cache(toks, names_filter=HP, stop_at_layer=LAYER + 1)
                x = c[HP].flatten(0, 1).float()
                z = sae.encode(x)
                fvu.append(((x - sae.decode(z)) ** 2).sum() / ((x - x.mean(0)) ** 2).sum())
                l0.append((z > 0).float().sum(-1).mean())
            print(f"  pre_bias={str(pre_bias):5}  input_scale={scale:7.2f}   "
                  f"FVU={torch.stack(fvu).mean():.4f}   L0={torch.stack(l0).mean():.1f}")
    print("  -> pick FVU ~0.05-0.2 with L0 matching Goodfire's model card; set "
          "PRE_BIAS / INPUT_SCALE (module constants) to that row.")
