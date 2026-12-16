namespace SapphTools.Credential; 
public class CredentialException : Exception {
    public CredentialException() : base() { }
    public CredentialException(string message) : base(message) { }
    public CredentialException(string message, Exception innerException) : base(message, innerException) { }
}