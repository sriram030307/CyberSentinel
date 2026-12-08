package entity;

import java.util.Objects;

/** A company whose logs are monitored by Aegis Cyber Defense. Maps to the Client table. */
public class Client {

    private int clientId;
    private String companyName;

    public Client() {
    }

    public Client(int clientId, String companyName) {
        setClientId(clientId);
        setCompanyName(companyName);
    }

    public int getClientId() {
        return clientId;
    }

    public void setClientId(int clientId) {
        this.clientId = Checks.requireNonNegative(clientId, "ClientID");
    }

    public String getCompanyName() {
        return companyName;
    }

    public void setCompanyName(String companyName) {
        this.companyName = Checks.requireText(companyName, "CompanyName", 100);
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof Client other && clientId == other.clientId && Objects.equals(companyName, other.companyName);
    }

    @Override
    public int hashCode() {
        return Objects.hash(clientId, companyName);
    }

    @Override
    public String toString() {
        return "Client{id=" + clientId + ", name='" + companyName + "'}";
    }
}
