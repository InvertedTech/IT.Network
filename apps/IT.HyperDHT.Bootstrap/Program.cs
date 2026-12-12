// Unimplemented services must fail explicitly instead of appearing to run.
Console.Error.WriteLine("The HyperDHT bootstrap service is not implemented. It is scheduled for Phase 2 (docs/phases/02.md) and depends on the Phase 1 native foundation gate (docs/STATUS.md).");
return 70; // EX_SOFTWARE
