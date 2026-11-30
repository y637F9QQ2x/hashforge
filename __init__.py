try:
    from .hashforge.plugin import register as _r
    _r()
except ImportError:
    pass
