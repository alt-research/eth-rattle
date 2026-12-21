"""Adds eth-rattle to a copy of ethereum-package, under its own name: package.py FOLDER.

The package has a launcher for each client that it knows. This makes one for eth-rattle from one of
these, and start.py turns the options that it gives into those of eth-rattle.
"""

import pathlib
import sys

MODEL = "ethrex"


def change(path, *changes):
    text = path.read_text()
    for old, new in changes:
        if text.count(old) != 1:
            sys.exit("%s has changed: %r is there %d times" % (path, old, text.count(old)))
        text = text.replace(old, new)
    path.write_text(text)


def main():
    source = pathlib.Path(sys.argv[1]) / "src"
    text = (source / "el" / MODEL / (MODEL + "_launcher.star")).read_text()
    for old, new in [
        ('"/usr/local/bin/%s"' % MODEL, '"/usr/local/bin/client"'),
        ('client_name="%s"' % MODEL, 'client_name="eth-rattle"'),
        ('"/data/%s/' % MODEL, '"/data/eth-rattle/'),
        ('"%s"' % MODEL, '"client"'),
        (MODEL, "eth_rattle"),
    ]:
        text = text.replace(old, new)
    folder = source / "el" / "eth_rattle"
    folder.mkdir()
    (folder / "eth_rattle_launcher.star").write_text(text)

    line = '    %s="%s",\n' % (MODEL, MODEL)
    name = '    eth_rattle="eth-rattle",\n'
    change(source / "package_io" / "constants.star", (line, line + name))
    line = '    "%s": "ethpandaops/%s:main",\n' % (MODEL, MODEL)
    image = '    "eth-rattle": "eth-rattle:local",\n'
    change(source / "package_io" / "input_parser.star", (line, line + image))
    line = '%s = import_module("./%s/%s_launcher.star")\n' % (MODEL, MODEL, MODEL)
    entry = "        constants.EL_TYPE.%s: {\n" % MODEL
    own = """        constants.EL_TYPE.eth_rattle: {
            "launcher": eth_rattle.new_eth_rattle_launcher(
                el_cl_data,
                jwt_file,
            ),
            "get_config": eth_rattle.get_config,
            "get_el_context": eth_rattle.get_el_context,
        },
"""
    change(
        source / "el" / "el_launcher.star",
        (line, line + 'eth_rattle = import_module("./eth_rattle/eth_rattle_launcher.star")\n'),
        (entry, own + entry),
    )


if __name__ == "__main__":
    main()
