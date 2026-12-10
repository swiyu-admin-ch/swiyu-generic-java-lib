package ch.admin.bj.swiyu.tsverifier.statement;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.util.UUID;

/**
 * A trust protocol 2.0 statement with the fields required in the jwt format
 */
@Getter
@Setter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@JsonIgnoreProperties(ignoreUnknown = true)
public class Statement {

    private StatementHeader statementHeaders;
    /**
     * Issuance time of the trust statement
     */
    private Long iat;
    /**
     * Expiration time of the trust statement
     */
    private Long exp;

    /**
     * Identifier of the statement
     */
    private UUID jti;

    /**
     * Full Serialized JWT
     */
    @JsonIgnore
    private String serializedJwt;

    public void setExp(Instant date) {
        this.exp = date.getEpochSecond();
    }

    public void setIat(Instant date) {
        this.iat = date.getEpochSecond();
    }
}
