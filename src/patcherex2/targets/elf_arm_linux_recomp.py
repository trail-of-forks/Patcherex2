from ..components.binary_analyzers.angr import AngrAnalyzer
from ..components.binary_analyzers.ghidra import GhidraAnalyzer
from ..components.binary_analyzers.ida import IDAAnalyzer
from ..components.compilers.llvm_recomp_arm import LLVMRecompArm
from .elf_arm_linux import ElfArmLinux


class ElfArmLinuxRecomp(ElfArmLinux):
    @staticmethod
    def detect_target(binary_path: str) -> bool:
        return False

    def get_compiler(self, compiler):
        compiler = compiler or "llvm_recomp"
        if compiler == "llvm_recomp":
            return LLVMRecompArm(
                self.p, compiler_flags=["-target", "arm-linux-gnueabihf"]
            )
        raise NotImplementedError()

    def get_binary_analyzer(self, binary_analyzer, **kwargs):
        binary_analyzer = binary_analyzer or "angr"
        if binary_analyzer == "angr":
            return AngrAnalyzer(self.binary_path, **kwargs)
        if binary_analyzer == "ida":
            return IDAAnalyzer(self.binary_path, **kwargs)
        if binary_analyzer == "ghidra":
            return GhidraAnalyzer(self.binary_path, **kwargs)
        raise NotImplementedError()
