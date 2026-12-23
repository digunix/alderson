# Alderson Python Runtime

Zero-PyTorch ONNX Runtime package for [Alderson](https://github.com/divergentlabsxyz/alderson).

Install and pull weights from Hugging Face:

```bash
pip install ./python
alderson-pull --repo divergentlabs/alderson --out ./models/alderson
python -m alderson.runtime --bundle ./models/alderson/onnx --host 0.0.0.0 --port 8080
```

See the repository README for benchmarks, API endpoints, and deployment options.
