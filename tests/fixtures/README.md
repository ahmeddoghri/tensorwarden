Real artifacts written by PyTorch (`torch.save`), kept small on purpose:

- `state_dict.pt`: `torch.save(model.state_dict(), ...)` — the recommended
  way to save weights. Contains only standard tensor-rebuild globals.
- `full_model.pt`: `torch.save(model, ...)` — pickles the module object
  itself, so loading it instantiates arbitrary classes.

They exist so the scanner is tested against the files people actually have,
not only against hand-built fixtures.
