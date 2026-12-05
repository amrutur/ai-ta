"""Tiny helpers to build notebook dicts in tests."""


def md(src, **nbgrader):
    c = {"cell_type": "markdown", "metadata": {}, "source": src}
    if nbgrader:
        c["metadata"]["nbgrader"] = {"schema_version": 3, **nbgrader}
    return c


def code(src, outputs=None, **nbgrader):
    c = {"cell_type": "code", "metadata": {}, "source": src, "outputs": outputs or [],
         "execution_count": None}
    if nbgrader:
        c["metadata"]["nbgrader"] = {"schema_version": 3, **nbgrader}
    return c


def raw(src):
    return {"cell_type": "raw", "metadata": {}, "source": src}


def stream(text):
    return {"output_type": "stream", "name": "stdout", "text": text}


def image(data="iVBORw0KGgo=", mime="image/png"):
    return {"output_type": "display_data", "data": {mime: data, "text/plain": "<Figure>"}, "metadata": {}}


def nb(*cells):
    return {"nbformat": 4, "nbformat_minor": 5, "metadata": {}, "cells": list(cells)}
