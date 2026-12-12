"""Offline design contract: O01 to O25.

Run one case with:  python3 -m unittest -v tests.test_contract.OfflineContract.test_o01
"""

from tests._contract_a import ContractA
from tests._contract_b import ContractB
from tests._contract_c import ContractC
from tests.helpers import OfflineTestCase


class OfflineContract(ContractA, ContractB, ContractC, OfflineTestCase):
    """Every check runs with sockets blocked and synthetic values only."""
