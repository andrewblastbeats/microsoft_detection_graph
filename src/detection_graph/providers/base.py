from typing import Protocol, runtime_checkable
from typing import List

from detection_graph.models.detection import DetectionRule


@runtime_checkable
class DetectionProvider(Protocol):
    """Protocol that providers must implement to normalize vendor payloads.

    Providers should implement a lightweight, testable interface that returns
    a list of canonical `DetectionRule` objects. Providers are responsible for
    reading their input format (file, export, or API), validating required
    fields, and preserving source identifiers in the returned models.
    """

    def get_rules(self) -> List[DetectionRule]:
        ...
