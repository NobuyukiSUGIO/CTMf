#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Async Compatibility Module

Centrally manages the global application of nest_asyncio.
Eliminates individual calls in each agent by applying it once at import time.
"""

import nest_asyncio as _nest_asyncio

_nest_asyncio.apply()
